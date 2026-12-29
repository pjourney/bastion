//! Persistent investigation boards and link-chart snapshots.
//!
//! Pure domain types: no SQLite and no UI. Callers hydrate a [`BoardSnapshot`] against a
//! loaded case, apply an optional TLP ceiling, then export deterministic JSON or SVG.
//! Manual notes, group frames, and connectors stay [`Provenance::Analyst`]. Referenced
//! entities, findings, and sources keep their stored provenance — AI is never relabelled
//! as collected fact.

use std::collections::{HashMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::common::{Provenance, Timestamp};
use super::entity::Entity;
use super::finding::Finding;
use super::marking::Marking;
use super::redaction::{effective_marking, marking_from_fields};
use super::source::Source;
use super::workspace::InvestigationData;

/// Placeholder written over titles, notes, and labels that exceed a TLP ceiling.
pub const REDACTED_BOARD_TEXT: &str = "[REDACTED]";

/// Default viewport zoom for a newly created board.
pub const DEFAULT_BOARD_ZOOM: f64 = 1.0;

/// Default group-frame fill when the analyst does not pick a colour.
pub const DEFAULT_GROUP_COLOR: &str = "#d6d3cd";

/// Maximum sticky-note / group label length after trim.
pub const MAX_BOARD_LABEL_CHARS: usize = 200;

/// Maximum sticky-note body length after trim.
pub const MAX_BOARD_BODY_CHARS: usize = 8_000;

/// Maximum connector label length after trim.
pub const MAX_CONNECTOR_LABEL_CHARS: usize = 200;

/// Maximum nodes accepted on a board replace / persist.
pub const MAX_BOARD_NODES: usize = 400;

/// Maximum connectors accepted on a board replace / persist.
pub const MAX_BOARD_CONNECTORS: usize = 800;

/// Top entities placed by deterministic auto-layout.
pub const SEED_TOP_ENTITY_LIMIT: usize = 12;

/// Seed card width used by the structured grid.
pub const BOARD_SEED_CARD_WIDTH: f64 = 252.0;

/// Seed card height used by the structured grid.
pub const BOARD_SEED_CARD_HEIGHT: f64 = 72.0;

/// Horizontal gap between seeded cards.
pub const BOARD_SEED_GAP_X: f64 = 96.0;

/// Vertical gap between seeded cards.
pub const BOARD_SEED_GAP_Y: f64 = 72.0;

/// Left origin of the seeded grid.
pub const BOARD_SEED_ORIGIN_X: f64 = 48.0;

/// Top origin of the seeded grid.
pub const BOARD_SEED_ORIGIN_Y: f64 = 48.0;

/// Columns in the seeded grid.
pub const BOARD_SEED_COLUMNS: usize = 4;

/// Domain error for illegal board state at a trust boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoardError {
    pub message: String,
}

impl BoardError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for BoardError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for BoardError {}

/// Canvas pan and zoom. Coordinates must be finite; zoom must be finite and positive.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct BoardViewport {
    pub x: f64,
    pub y: f64,
    pub zoom: f64,
}

impl Default for BoardViewport {
    fn default() -> Self {
        Self {
            x: 0.0,
            y: 0.0,
            zoom: DEFAULT_BOARD_ZOOM,
        }
    }
}

impl BoardViewport {
    pub fn new(x: f64, y: f64, zoom: f64) -> Result<Self, BoardError> {
        Ok(Self {
            x: validate_finite_coord(x, "viewport.x")?,
            y: validate_finite_coord(y, "viewport.y")?,
            zoom: validate_positive_zoom(zoom)?,
        })
    }
}

/// What a board node represents.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BoardNodeKind {
    Entity {
        entity_id: Uuid,
    },
    Finding {
        finding_id: Uuid,
    },
    Source {
        source_id: Uuid,
    },
    StickyNote {
        title: String,
        body: String,
    },
    GroupFrame {
        label: String,
        width: f64,
        height: f64,
        color: String,
    },
}

impl BoardNodeKind {
    pub fn type_key(&self) -> &'static str {
        match self {
            Self::Entity { .. } => "entity",
            Self::Finding { .. } => "finding",
            Self::Source { .. } => "source",
            Self::StickyNote { .. } => "sticky_note",
            Self::GroupFrame { .. } => "group_frame",
        }
    }

    pub fn is_group_frame(&self) -> bool {
        matches!(self, Self::GroupFrame { .. })
    }

    pub fn referenced_id(&self) -> Option<Uuid> {
        match self {
            Self::Entity { entity_id } => Some(*entity_id),
            Self::Finding { finding_id } => Some(*finding_id),
            Self::Source { source_id } => Some(*source_id),
            Self::StickyNote { .. } | Self::GroupFrame { .. } => None,
        }
    }
}

/// Visual style of a manual analytical connector.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoardConnectorStyle {
    #[default]
    Solid,
    Dashed,
    Contradicts,
    Supports,
}

impl BoardConnectorStyle {
    pub const ALL: [BoardConnectorStyle; 4] = [
        BoardConnectorStyle::Solid,
        BoardConnectorStyle::Dashed,
        BoardConnectorStyle::Contradicts,
        BoardConnectorStyle::Supports,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Solid => "solid",
            Self::Dashed => "dashed",
            Self::Contradicts => "contradicts",
            Self::Supports => "supports",
        }
    }

    pub fn parse(value: &str) -> Result<Self, BoardError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "solid" => Ok(Self::Solid),
            "dashed" | "dash" => Ok(Self::Dashed),
            "contradicts" | "contradict" => Ok(Self::Contradicts),
            "supports" | "support" => Ok(Self::Supports),
            other => Err(BoardError::new(format!(
                "unknown connector style {other:?}; use solid, dashed, contradicts, or supports"
            ))),
        }
    }
}

impl fmt::Display for BoardConnectorStyle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// One persisted investigation board.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InvestigationBoard {
    pub id: Uuid,
    pub investigation_id: Uuid,
    pub title: String,
    pub description: String,
    pub marking: Marking,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub viewport: BoardViewport,
}

/// One node placed on a board.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BoardNode {
    pub id: Uuid,
    pub board_id: Uuid,
    pub kind: BoardNodeKind,
    pub x: f64,
    pub y: f64,
    pub pinned: bool,
    pub group_id: Option<Uuid>,
    pub provenance: Provenance,
}

/// Manual analytical link between two nodes on the same board.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BoardConnector {
    pub id: Uuid,
    pub board_id: Uuid,
    pub from_node_id: Uuid,
    pub to_node_id: Uuid,
    pub label: String,
    pub style: BoardConnectorStyle,
    pub provenance: Provenance,
    pub confidence: Option<u8>,
}

/// Resolved entity summary attached to a hydrated node.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BoardEntitySummary {
    pub id: Uuid,
    pub short_ref: String,
    pub kind: String,
    pub value: String,
    pub label: String,
    pub provenance: Provenance,
    pub marking: Marking,
}

/// Resolved finding summary attached to a hydrated node.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BoardFindingSummary {
    pub id: Uuid,
    pub short_ref: String,
    pub title: String,
    pub provenance: Provenance,
    pub marking: Marking,
}

/// Resolved source summary attached to a hydrated node.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BoardSourceSummary {
    pub id: Uuid,
    pub short_ref: String,
    pub title: String,
    pub provenance: Provenance,
    pub marking: Marking,
}

/// Hydrated node with display title and optional resolved record.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BoardSnapshotNode {
    pub node: BoardNode,
    pub title: String,
    pub body: String,
    pub redacted: bool,
    pub marking: Marking,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity: Option<BoardEntitySummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding: Option<BoardFindingSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<BoardSourceSummary>,
}

/// Hydrated connector after optional TLP redaction.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BoardSnapshotConnector {
    pub connector: BoardConnector,
    pub redacted: bool,
}

/// Fully hydrated board ready for `show` / export.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BoardSnapshot {
    pub board: InvestigationBoard,
    pub nodes: Vec<BoardSnapshotNode>,
    pub connectors: Vec<BoardSnapshotConnector>,
    pub redacted_node_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_marking: Option<Marking>,
    pub board_redacted: bool,
}

impl BoardSnapshot {
    /// Deterministic pretty JSON. Node and connector order is already sorted.
    pub fn to_json(&self) -> Result<String, BoardError> {
        serde_json::to_string_pretty(self)
            .map_err(|error| BoardError::new(format!("could not serialize board JSON: {error}")))
    }

    /// Deterministic SVG link chart. All untrusted strings are XML-escaped.
    pub fn to_svg(&self) -> String {
        render_board_svg(self)
    }
}

/// Rejects `NaN` and infinities at a coordinate boundary.
pub fn validate_finite_coord(value: f64, field: &str) -> Result<f64, BoardError> {
    if !value.is_finite() {
        return Err(BoardError::new(format!(
            "{field} must be a finite number (got {value})"
        )));
    }
    Ok(value)
}

/// Zoom must be finite and strictly positive.
pub fn validate_positive_zoom(zoom: f64) -> Result<f64, BoardError> {
    let zoom = validate_finite_coord(zoom, "zoom")?;
    if zoom <= 0.0 {
        return Err(BoardError::new(format!(
            "zoom must be greater than 0 (got {zoom})"
        )));
    }
    Ok(zoom)
}

/// Optional connector confidence is `0..=100`.
pub fn validate_confidence(confidence: Option<u8>) -> Result<Option<u8>, BoardError> {
    match confidence {
        Some(value) if value > 100 => Err(BoardError::new(format!(
            "confidence must be between 0 and 100 (got {value})"
        ))),
        other => Ok(other),
    }
}

/// Group-frame dimensions must be finite and strictly positive.
pub fn validate_positive_size(value: f64, field: &str) -> Result<f64, BoardError> {
    let value = validate_finite_coord(value, field)?;
    if value <= 0.0 {
        return Err(BoardError::new(format!(
            "{field} must be greater than 0 (got {value})"
        )));
    }
    Ok(value)
}

/// Trims and bounds a required label.
pub fn validate_label(value: &str, field: &str, max_chars: usize) -> Result<String, BoardError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(BoardError::new(format!("{field} must not be empty")));
    }
    if trimmed.chars().count() > max_chars {
        return Err(BoardError::new(format!(
            "{field} must be at most {max_chars} characters"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validates a node kind, including finite group-frame geometry.
pub fn validate_node_kind(kind: &BoardNodeKind) -> Result<BoardNodeKind, BoardError> {
    match kind {
        BoardNodeKind::Entity { entity_id } => Ok(BoardNodeKind::Entity {
            entity_id: *entity_id,
        }),
        BoardNodeKind::Finding { finding_id } => Ok(BoardNodeKind::Finding {
            finding_id: *finding_id,
        }),
        BoardNodeKind::Source { source_id } => Ok(BoardNodeKind::Source {
            source_id: *source_id,
        }),
        BoardNodeKind::StickyNote { title, body } => {
            let title = validate_label(title, "note title", MAX_BOARD_LABEL_CHARS)?;
            let body = body.trim().to_string();
            if body.chars().count() > MAX_BOARD_BODY_CHARS {
                return Err(BoardError::new(format!(
                    "note body must be at most {MAX_BOARD_BODY_CHARS} characters"
                )));
            }
            Ok(BoardNodeKind::StickyNote { title, body })
        }
        BoardNodeKind::GroupFrame {
            label,
            width,
            height,
            color,
        } => {
            let label = validate_label(label, "group label", MAX_BOARD_LABEL_CHARS)?;
            let width = validate_positive_size(*width, "group width")?;
            let height = validate_positive_size(*height, "group height")?;
            let color = normalize_group_color(color)?;
            Ok(BoardNodeKind::GroupFrame {
                label,
                width,
                height,
                color,
            })
        }
    }
}

/// Accepts `#RGB`, `#RRGGBB`, or `#RRGGBBAA`. Empty becomes the default fill.
pub fn normalize_group_color(color: &str) -> Result<String, BoardError> {
    let trimmed = color.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_GROUP_COLOR.to_string());
    }
    let hex = trimmed.strip_prefix('#').unwrap_or(trimmed);
    let valid_len = matches!(hex.len(), 3 | 6 | 8);
    if !valid_len || !hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(BoardError::new(format!(
            "group color must be a hex value like #RRGGBB (got {trimmed:?})"
        )));
    }
    Ok(format!("#{}", hex.to_ascii_lowercase()))
}

/// Rejects a self-loop connector.
pub fn validate_connector_endpoints(
    from_node_id: Uuid,
    to_node_id: Uuid,
) -> Result<(), BoardError> {
    if from_node_id == to_node_id {
        return Err(BoardError::new(
            "connector cannot be a self-loop (from_node_id == to_node_id)",
        ));
    }
    Ok(())
}

/// Provenance for a newly placed node.
///
/// Sticky notes and group frames are always analyst-authored. Referenced records keep
/// their stored provenance, including `agent`.
pub fn provenance_for_node_kind(
    kind: &BoardNodeKind,
    data: &InvestigationData,
) -> Result<Provenance, BoardError> {
    match kind {
        BoardNodeKind::StickyNote { .. } | BoardNodeKind::GroupFrame { .. } => {
            Ok(Provenance::Analyst)
        }
        BoardNodeKind::Entity { entity_id } => data
            .entities
            .iter()
            .find(|entity| entity.id == *entity_id)
            .map(|entity| entity.provenance)
            .ok_or_else(|| BoardError::new(format!("entity {entity_id} is not in this case"))),
        BoardNodeKind::Finding { finding_id } => data
            .findings
            .iter()
            .find(|finding| finding.id == *finding_id)
            .map(|finding| finding.provenance)
            .ok_or_else(|| BoardError::new(format!("finding {finding_id} is not in this case"))),
        BoardNodeKind::Source { source_id } => data
            .sources
            .iter()
            .find(|source| source.id == *source_id)
            .map(|source| source.provenance)
            .ok_or_else(|| BoardError::new(format!("source {source_id} is not in this case"))),
    }
}

/// Ensures a group reference points at a `GroupFrame` on the same board.
pub fn validate_group_reference(
    node_id: Uuid,
    board_id: Uuid,
    group_id: Option<Uuid>,
    nodes: &[BoardNode],
) -> Result<(), BoardError> {
    let Some(group_id) = group_id else {
        return Ok(());
    };
    if group_id == node_id {
        return Err(BoardError::new("a node cannot be grouped into itself"));
    }
    let Some(group) = nodes.iter().find(|node| node.id == group_id) else {
        return Err(BoardError::new(format!(
            "group {group_id} does not exist on this board"
        )));
    };
    if group.board_id != board_id {
        return Err(BoardError::new(
            "group reference must point to a GroupFrame on the same board",
        ));
    }
    if !group.kind.is_group_frame() {
        return Err(BoardError::new(format!(
            "group {group_id} is not a GroupFrame"
        )));
    }
    Ok(())
}

/// Ensures both connector endpoints exist on `board_id`.
pub fn validate_connector_membership(
    board_id: Uuid,
    from_node_id: Uuid,
    to_node_id: Uuid,
    nodes: &[BoardNode],
) -> Result<(), BoardError> {
    validate_connector_endpoints(from_node_id, to_node_id)?;
    let from = nodes
        .iter()
        .find(|node| node.id == from_node_id)
        .ok_or_else(|| BoardError::new(format!("from node {from_node_id} does not exist")))?;
    let to = nodes
        .iter()
        .find(|node| node.id == to_node_id)
        .ok_or_else(|| BoardError::new(format!("to node {to_node_id} does not exist")))?;
    if from.board_id != board_id || to.board_id != board_id {
        return Err(BoardError::new(
            "connector endpoints must belong to the same board",
        ));
    }
    Ok(())
}

/// Hydrates a board against case data and applies an optional TLP ceiling.
///
/// Above-ceiling titles, notes, values, and connector labels are replaced with
/// [`REDACTED_BOARD_TEXT`]. Referenced record ids on redacted nodes are cleared so
/// `show` / export cannot leak them.
pub fn hydrate_board_snapshot(
    board: InvestigationBoard,
    mut nodes: Vec<BoardNode>,
    mut connectors: Vec<BoardConnector>,
    data: &InvestigationData,
    max_marking: Option<Marking>,
) -> BoardSnapshot {
    nodes.sort_by_key(|node| node.id);
    connectors.sort_by_key(|connector| connector.id);

    let case_marking = data.investigation.marking;
    let board_marking = effective_marking(case_marking, board.marking);
    let board_redacted = max_marking.is_some_and(|ceiling| board_marking.exceeds(ceiling));

    let mut snapshot_nodes: Vec<BoardSnapshotNode> = nodes
        .iter()
        .map(|node| {
            hydrate_node(
                node,
                data,
                case_marking,
                board_marking,
                max_marking,
                board_redacted,
            )
        })
        .collect();
    snapshot_nodes.sort_by_key(|row| row.node.id);

    let redacted_ids: HashSet<Uuid> = snapshot_nodes
        .iter()
        .filter(|row| row.redacted)
        .map(|row| row.node.id)
        .collect();
    let redacted_node_count = redacted_ids.len() as u64;

    let mut snapshot_connectors: Vec<BoardSnapshotConnector> = connectors
        .into_iter()
        .map(|mut connector| {
            let redacted = board_redacted
                || redacted_ids.contains(&connector.from_node_id)
                || redacted_ids.contains(&connector.to_node_id);
            if redacted {
                connector.label = REDACTED_BOARD_TEXT.to_string();
            }
            BoardSnapshotConnector {
                connector,
                redacted,
            }
        })
        .collect();
    snapshot_connectors.sort_by_key(|row| row.connector.id);

    let mut board = board;
    if board_redacted {
        board.title = REDACTED_BOARD_TEXT.to_string();
        board.description = REDACTED_BOARD_TEXT.to_string();
    }

    BoardSnapshot {
        board,
        nodes: snapshot_nodes,
        connectors: snapshot_connectors,
        redacted_node_count,
        max_marking,
        board_redacted,
    }
}

fn hydrate_node(
    node: &BoardNode,
    data: &InvestigationData,
    case_marking: Marking,
    board_marking: Marking,
    max_marking: Option<Marking>,
    board_redacted: bool,
) -> BoardSnapshotNode {
    let resolved = resolve_node_display(node, data, case_marking, board_marking);
    let exceeds = max_marking.is_some_and(|ceiling| resolved.marking.exceeds(ceiling));
    let redacted = board_redacted || exceeds;
    if redacted {
        return BoardSnapshotNode {
            node: redact_node(node),
            title: REDACTED_BOARD_TEXT.to_string(),
            body: REDACTED_BOARD_TEXT.to_string(),
            redacted: true,
            marking: resolved.marking,
            entity: None,
            finding: None,
            source: None,
        };
    }
    BoardSnapshotNode {
        node: node.clone(),
        title: resolved.title,
        body: resolved.body,
        redacted: false,
        marking: resolved.marking,
        entity: resolved.entity,
        finding: resolved.finding,
        source: resolved.source,
    }
}

struct ResolvedNodeDisplay {
    title: String,
    body: String,
    marking: Marking,
    entity: Option<BoardEntitySummary>,
    finding: Option<BoardFindingSummary>,
    source: Option<BoardSourceSummary>,
}

fn resolve_node_display(
    node: &BoardNode,
    data: &InvestigationData,
    case_marking: Marking,
    board_marking: Marking,
) -> ResolvedNodeDisplay {
    match &node.kind {
        BoardNodeKind::StickyNote { title, body } => ResolvedNodeDisplay {
            title: title.clone(),
            body: body.clone(),
            marking: board_marking,
            entity: None,
            finding: None,
            source: None,
        },
        BoardNodeKind::GroupFrame { label, .. } => ResolvedNodeDisplay {
            title: label.clone(),
            body: String::new(),
            marking: board_marking,
            entity: None,
            finding: None,
            source: None,
        },
        BoardNodeKind::Entity { entity_id } => match find_entity(data, *entity_id) {
            Some(entity) => {
                let marking = effective_marking(case_marking, entity.marking());
                ResolvedNodeDisplay {
                    title: entity.display_name().to_string(),
                    body: entity.value.clone(),
                    marking,
                    entity: Some(BoardEntitySummary {
                        id: entity.id,
                        short_ref: entity.short_ref().to_string(),
                        kind: entity.kind.as_str().to_string(),
                        value: entity.value.clone(),
                        label: entity.label.clone(),
                        provenance: entity.provenance,
                        marking,
                    }),
                    finding: None,
                    source: None,
                }
            }
            None => unresolved_display("missing entity", board_marking),
        },
        BoardNodeKind::Finding { finding_id } => match find_finding(data, *finding_id) {
            Some(finding) => {
                let marking = finding_node_marking(case_marking, finding, data);
                ResolvedNodeDisplay {
                    title: finding.title.clone(),
                    body: finding.details.clone(),
                    marking,
                    entity: None,
                    finding: Some(BoardFindingSummary {
                        id: finding.id,
                        short_ref: finding.short_ref().to_string(),
                        title: finding.title.clone(),
                        provenance: finding.provenance,
                        marking,
                    }),
                    source: None,
                }
            }
            None => unresolved_display("missing finding", board_marking),
        },
        BoardNodeKind::Source { source_id } => match find_source(data, *source_id) {
            Some(source) => {
                let marking = effective_marking(case_marking, marking_from_fields(&source.fields));
                ResolvedNodeDisplay {
                    title: source.title.clone(),
                    body: source.url.clone().unwrap_or_default(),
                    marking,
                    entity: None,
                    finding: None,
                    source: Some(BoardSourceSummary {
                        id: source.id,
                        short_ref: source.short_ref().to_string(),
                        title: source.title.clone(),
                        provenance: source.provenance,
                        marking,
                    }),
                }
            }
            None => unresolved_display("missing source", board_marking),
        },
    }
}

fn unresolved_display(title: &str, marking: Marking) -> ResolvedNodeDisplay {
    ResolvedNodeDisplay {
        title: title.to_string(),
        body: String::new(),
        marking,
        entity: None,
        finding: None,
        source: None,
    }
}

fn redact_node(node: &BoardNode) -> BoardNode {
    let kind = match &node.kind {
        BoardNodeKind::Entity { .. } => BoardNodeKind::Entity {
            entity_id: Uuid::nil(),
        },
        BoardNodeKind::Finding { .. } => BoardNodeKind::Finding {
            finding_id: Uuid::nil(),
        },
        BoardNodeKind::Source { .. } => BoardNodeKind::Source {
            source_id: Uuid::nil(),
        },
        BoardNodeKind::StickyNote { .. } => BoardNodeKind::StickyNote {
            title: REDACTED_BOARD_TEXT.to_string(),
            body: REDACTED_BOARD_TEXT.to_string(),
        },
        BoardNodeKind::GroupFrame {
            width,
            height,
            color,
            ..
        } => BoardNodeKind::GroupFrame {
            label: REDACTED_BOARD_TEXT.to_string(),
            width: *width,
            height: *height,
            color: color.clone(),
        },
    };
    BoardNode {
        id: node.id,
        board_id: node.board_id,
        kind,
        x: node.x,
        y: node.y,
        pinned: node.pinned,
        group_id: node.group_id,
        provenance: node.provenance,
    }
}

fn finding_node_marking(case: Marking, finding: &Finding, data: &InvestigationData) -> Marking {
    let mut marking = effective_marking(case, finding.marking);
    for source_id in &finding.source_ids {
        if let Some(source) = find_source(data, *source_id) {
            marking = marking.restrict(marking_from_fields(&source.fields));
        }
    }
    marking
}

fn find_entity(data: &InvestigationData, id: Uuid) -> Option<&Entity> {
    data.entities.iter().find(|entity| entity.id == id)
}

fn find_finding(data: &InvestigationData, id: Uuid) -> Option<&Finding> {
    data.findings.iter().find(|finding| finding.id == id)
}

fn find_source(data: &InvestigationData, id: Uuid) -> Option<&Source> {
    data.sources.iter().find(|source| source.id == id)
}

/// JSON used by leak tests: titles and notes must not survive redaction.
pub fn board_snapshot_json_for_leak_check(snapshot: &BoardSnapshot) -> Result<String, BoardError> {
    snapshot.to_json()
}

fn render_board_svg(snapshot: &BoardSnapshot) -> String {
    let mut nodes = snapshot.nodes.clone();
    nodes.sort_by_key(|row| row.node.id);
    let mut connectors = snapshot.connectors.clone();
    connectors.sort_by_key(|row| row.connector.id);

    let (min_x, min_y, max_x, max_y) = svg_bounds(&nodes);
    let pad = 48.0;
    let width = (max_x - min_x + pad * 2.0).max(320.0);
    let height = (max_y - min_y + pad * 2.0 + 36.0).max(200.0);
    let origin_x = min_x - pad;
    let origin_y = min_y - pad;

    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{}\" height=\"{}\" viewBox=\"0 0 {} {}\">\n",
        format_coord(width),
        format_coord(height),
        format_coord(width),
        format_coord(height)
    ));
    out.push_str("  <rect width=\"100%\" height=\"100%\" fill=\"#f7f4ee\"/>\n");
    out.push_str(&format!(
        "  <text x=\"16\" y=\"24\" font-family=\"sans-serif\" font-size=\"16\" fill=\"#1f1d1a\">{}</text>\n",
        escape_xml(&snapshot.board.title)
    ));

    let centers: HashMap<Uuid, (f64, f64)> = nodes
        .iter()
        .map(|row| {
            let (cx, cy) = node_center(row);
            (row.node.id, (cx - origin_x, cy - origin_y + 28.0))
        })
        .collect();

    for row in connectors.iter() {
        let Some((x1, y1)) = centers.get(&row.connector.from_node_id).copied() else {
            continue;
        };
        let Some((x2, y2)) = centers.get(&row.connector.to_node_id).copied() else {
            continue;
        };
        let (stroke, dash) = connector_stroke(row.connector.style);
        out.push_str(&format!(
            "  <line x1=\"{}\" y1=\"{}\" x2=\"{}\" y2=\"{}\" stroke=\"{stroke}\" stroke-width=\"1.5\"{dash}/>\n",
            format_coord(x1),
            format_coord(y1),
            format_coord(x2),
            format_coord(y2)
        ));
        if !row.connector.label.is_empty() {
            let mx = (x1 + x2) / 2.0;
            let my = (y1 + y2) / 2.0 - 6.0;
            out.push_str(&format!(
                "  <text x=\"{}\" y=\"{}\" font-family=\"sans-serif\" font-size=\"11\" fill=\"#3f3a34\" text-anchor=\"middle\">{}</text>\n",
                format_coord(mx),
                format_coord(my),
                escape_xml(&row.connector.label)
            ));
        }
    }

    let mut frames: Vec<&BoardSnapshotNode> = nodes
        .iter()
        .filter(|row| row.node.kind.is_group_frame())
        .collect();
    frames.sort_by_key(|row| row.node.id);
    for row in frames {
        out.push_str(&render_group_svg(row, origin_x, origin_y));
    }

    let mut cards: Vec<&BoardSnapshotNode> = nodes
        .iter()
        .filter(|row| !row.node.kind.is_group_frame())
        .collect();
    cards.sort_by_key(|row| row.node.id);
    for row in cards {
        out.push_str(&render_card_svg(row, origin_x, origin_y));
    }

    out.push_str("</svg>\n");
    out
}

fn svg_bounds(nodes: &[BoardSnapshotNode]) -> (f64, f64, f64, f64) {
    if nodes.is_empty() {
        return (0.0, 0.0, 240.0, 120.0);
    }
    let mut min_x = f64::INFINITY;
    let mut min_y = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY;
    let mut max_y = f64::NEG_INFINITY;
    for row in nodes {
        let (x, y, w, h) = node_box(row);
        min_x = min_x.min(x);
        min_y = min_y.min(y);
        max_x = max_x.max(x + w);
        max_y = max_y.max(y + h);
    }
    (min_x, min_y, max_x, max_y)
}

fn node_box(row: &BoardSnapshotNode) -> (f64, f64, f64, f64) {
    match &row.node.kind {
        BoardNodeKind::GroupFrame { width, height, .. } => {
            (row.node.x, row.node.y, *width, *height)
        }
        _ => (row.node.x, row.node.y, 160.0, 56.0),
    }
}

fn node_center(row: &BoardSnapshotNode) -> (f64, f64) {
    let (x, y, w, h) = node_box(row);
    (x + w / 2.0, y + h / 2.0)
}

fn render_group_svg(row: &BoardSnapshotNode, origin_x: f64, origin_y: f64) -> String {
    let BoardNodeKind::GroupFrame {
        width,
        height,
        color,
        ..
    } = &row.node.kind
    else {
        return String::new();
    };
    let x = row.node.x - origin_x;
    let y = row.node.y - origin_y + 28.0;
    format!(
        "  <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" fill=\"{}\" fill-opacity=\"0.35\" stroke=\"#6b645c\" stroke-width=\"1\"/>\n  <text x=\"{}\" y=\"{}\" font-family=\"sans-serif\" font-size=\"12\" fill=\"#1f1d1a\">{}</text>\n",
        format_coord(x),
        format_coord(y),
        format_coord(*width),
        format_coord(*height),
        escape_xml(color),
        format_coord(x + 8.0),
        format_coord(y + 16.0),
        escape_xml(&row.title)
    )
}

fn render_card_svg(row: &BoardSnapshotNode, origin_x: f64, origin_y: f64) -> String {
    let x = row.node.x - origin_x;
    let y = row.node.y - origin_y + 28.0;
    let fill = if row.redacted { "#ece7df" } else { "#ffffff" };
    format!(
        "  <rect x=\"{}\" y=\"{}\" width=\"160\" height=\"56\" rx=\"6\" fill=\"{fill}\" stroke=\"#6b645c\" stroke-width=\"1\"/>\n  <text x=\"{}\" y=\"{}\" font-family=\"sans-serif\" font-size=\"12\" fill=\"#1f1d1a\">{}</text>\n  <text x=\"{}\" y=\"{}\" font-family=\"sans-serif\" font-size=\"10\" fill=\"#5c564e\">{} · {}</text>\n",
        format_coord(x),
        format_coord(y),
        format_coord(x + 8.0),
        format_coord(y + 22.0),
        escape_xml(&row.title),
        format_coord(x + 8.0),
        format_coord(y + 40.0),
        escape_xml(row.node.kind.type_key()),
        escape_xml(row.node.provenance.badge())
    )
}

fn connector_stroke(style: BoardConnectorStyle) -> (&'static str, &'static str) {
    match style {
        BoardConnectorStyle::Solid => ("#3f3a34", ""),
        BoardConnectorStyle::Dashed => ("#3f3a34", " stroke-dasharray=\"6 4\""),
        BoardConnectorStyle::Contradicts => ("#9b2c2c", " stroke-dasharray=\"4 3\""),
        BoardConnectorStyle::Supports => ("#276749", ""),
    }
}

fn format_coord(value: f64) -> String {
    if !value.is_finite() {
        return "0".to_string();
    }
    let formatted = format!("{value:.3}");
    formatted
        .trim_end_matches('0')
        .trim_end_matches('.')
        .to_string()
}

/// Escapes XML 1.0 text and strips illegal control characters.
pub fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if is_illegal_xml_char(c) => {}
            c => out.push(c),
        }
    }
    out
}

fn is_illegal_xml_char(ch: char) -> bool {
    let code = ch as u32;
    matches!(code, 0x00..=0x08 | 0x0B | 0x0C | 0x0E..=0x1F)
}

/// One node produced by deterministic auto-layout.
#[derive(Clone, Debug, PartialEq)]
pub struct BoardSeedNode {
    pub id: Uuid,
    pub kind: BoardNodeKind,
    pub x: f64,
    pub y: f64,
    pub pinned: bool,
}

/// One relationship connector produced by deterministic auto-layout.
#[derive(Clone, Debug, PartialEq)]
pub struct BoardSeedConnector {
    pub id: Uuid,
    pub from_node_id: Uuid,
    pub to_node_id: Uuid,
    pub label: String,
    pub style: BoardConnectorStyle,
}

/// Deterministic seed plan: top entities on a grid plus intra-set relationships.
#[derive(Clone, Debug, PartialEq)]
pub struct BoardSeedPlan {
    pub nodes: Vec<BoardSeedNode>,
    pub connectors: Vec<BoardSeedConnector>,
}

/// Ranks canonical case entities and lays them onto a structured grid.
///
/// Ranking is degree descending, then `seq` ascending, then id. Absorbed
/// constituents are omitted. Node and connector ids are UUID v5 values derived
/// from `board_id`, so a repeated seed of the same empty board is stable.
pub fn plan_board_seed(board_id: Uuid, data: &InvestigationData) -> BoardSeedPlan {
    let mut degree: HashMap<Uuid, usize> = HashMap::new();
    for relationship in &data.relationships {
        let from_id = data.canonical_id(relationship.from_id);
        let to_id = data.canonical_id(relationship.to_id);
        if from_id == to_id {
            continue;
        }
        *degree.entry(from_id).or_insert(0) += 1;
        *degree.entry(to_id).or_insert(0) += 1;
    }

    let mut ranked: Vec<&Entity> = data
        .entities
        .iter()
        .filter(|entity| !data.is_absorbed(entity.id))
        .collect();
    ranked.sort_by(|left, right| {
        let left_degree = degree.get(&left.id).copied().unwrap_or(0);
        let right_degree = degree.get(&right.id).copied().unwrap_or(0);
        right_degree
            .cmp(&left_degree)
            .then(left.seq.cmp(&right.seq))
            .then(left.id.cmp(&right.id))
    });
    ranked.truncate(SEED_TOP_ENTITY_LIMIT);

    let mut nodes = Vec::with_capacity(ranked.len());
    let mut node_by_entity: HashMap<Uuid, Uuid> = HashMap::new();
    for (index, entity) in ranked.iter().enumerate() {
        let column = index % BOARD_SEED_COLUMNS;
        let row = index / BOARD_SEED_COLUMNS;
        let x = BOARD_SEED_ORIGIN_X + (column as f64) * (BOARD_SEED_CARD_WIDTH + BOARD_SEED_GAP_X);
        let y = BOARD_SEED_ORIGIN_Y + (row as f64) * (BOARD_SEED_CARD_HEIGHT + BOARD_SEED_GAP_Y);
        let node_id = Uuid::new_v5(&board_id, entity.id.as_bytes());
        node_by_entity.insert(entity.id, node_id);
        nodes.push(BoardSeedNode {
            id: node_id,
            kind: BoardNodeKind::Entity {
                entity_id: entity.id,
            },
            x,
            y,
            pinned: true,
        });
    }

    let mut connectors = Vec::new();
    let mut seen_pairs: HashSet<(Uuid, Uuid, String)> = HashSet::new();
    let mut relationships = data.relationships.clone();
    relationships.sort_by_key(|relationship| relationship.id);
    for relationship in relationships {
        let from_id = data.canonical_id(relationship.from_id);
        let to_id = data.canonical_id(relationship.to_id);
        if from_id == to_id {
            continue;
        }
        let Some(from_node_id) = node_by_entity.get(&from_id).copied() else {
            continue;
        };
        let Some(to_node_id) = node_by_entity.get(&to_id).copied() else {
            continue;
        };
        let label = relationship.kind.trim().to_string();
        if !seen_pairs.insert((from_id, to_id, label.clone())) {
            continue;
        }
        connectors.push(BoardSeedConnector {
            id: Uuid::new_v5(&board_id, relationship.id.as_bytes()),
            from_node_id,
            to_node_id,
            label,
            style: BoardConnectorStyle::Solid,
        });
    }
    connectors.sort_by_key(|connector| connector.id);

    BoardSeedPlan { nodes, connectors }
}

/// Rejects a replace payload that exceeds board capacity.
pub fn validate_board_capacity(
    node_count: usize,
    connector_count: usize,
) -> Result<(), BoardError> {
    if node_count > MAX_BOARD_NODES {
        return Err(BoardError::new(format!(
            "board cannot hold more than {MAX_BOARD_NODES} nodes (got {node_count})"
        )));
    }
    if connector_count > MAX_BOARD_CONNECTORS {
        return Err(BoardError::new(format!(
            "board cannot hold more than {MAX_BOARD_CONNECTORS} connectors (got {connector_count})"
        )));
    }
    Ok(())
}

/// Parses a board node kind key used by the CLI.
pub fn parse_board_node_kind_key(value: &str) -> Result<&'static str, BoardError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "entity" => Ok("entity"),
        "finding" => Ok("finding"),
        "source" => Ok("source"),
        "note" | "sticky" | "sticky_note" | "stickynote" => Ok("sticky_note"),
        "group" | "group_frame" | "frame" => Ok("group_frame"),
        other => Err(BoardError::new(format!(
            "unknown node kind {other:?}; use entity, finding, source, note, or group"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::common::now;
    use crate::model::entity::EntityKind;
    use crate::model::investigation::Investigation;

    fn sample_investigation(marking: Marking) -> Investigation {
        let stamp = now();
        Investigation {
            id: Uuid::from_u128(1),
            name: "Board Case".into(),
            description: String::new(),
            tags: Vec::new(),
            marking,
            created_at: stamp,
            updated_at: stamp,
        }
    }

    fn sample_entity(id: u128, provenance: Provenance, value: &str) -> Entity {
        let stamp = now();
        Entity {
            id: Uuid::from_u128(id),
            investigation_id: Uuid::from_u128(1),
            seq: id as i64,
            kind: EntityKind::Domain,
            value: value.into(),
            label: String::new(),
            notes: String::new(),
            provenance,
            fields: crate::model::Fields::new(),
            source_ids: Vec::new(),
            created_at: stamp,
            updated_at: stamp,
        }
    }

    fn sample_finding(id: u128, provenance: Provenance, title: &str) -> Finding {
        let stamp = now();
        Finding {
            id: Uuid::from_u128(id),
            investigation_id: Uuid::from_u128(1),
            seq: id as i64,
            page_id: None,
            title: title.into(),
            details: "secret-finding-details".into(),
            confidence: crate::model::Confidence::Medium,
            provenance,
            source_ids: Vec::new(),
            marking: Marking::Unmarked,
            admiralty: None,
            created_at: stamp,
            updated_at: stamp,
        }
    }

    fn empty_data(marking: Marking) -> InvestigationData {
        InvestigationData {
            investigation: sample_investigation(marking),
            ..InvestigationData::empty(sample_investigation(marking))
        }
    }

    fn sample_board() -> InvestigationBoard {
        let stamp = now();
        InvestigationBoard {
            id: Uuid::from_u128(10),
            investigation_id: Uuid::from_u128(1),
            title: "Link chart".into(),
            description: "analyst board".into(),
            marking: Marking::Unmarked,
            created_at: stamp,
            updated_at: stamp,
            viewport: BoardViewport::default(),
        }
    }

    #[test]
    fn rejects_nan_infinity_and_non_positive_zoom() {
        assert!(validate_finite_coord(f64::NAN, "x").is_err());
        assert!(validate_finite_coord(f64::INFINITY, "y").is_err());
        assert!(validate_positive_zoom(0.0).is_err());
        assert!(validate_positive_zoom(-1.5).is_err());
        assert!(BoardViewport::new(0.0, 0.0, 1.0).is_ok());
        assert!(BoardViewport::new(f64::NAN, 0.0, 1.0).is_err());
    }

    #[test]
    fn rejects_self_loop_and_confidence_above_100() {
        let id = Uuid::from_u128(7);
        assert!(validate_connector_endpoints(id, id).is_err());
        assert!(validate_confidence(Some(101)).is_err());
        assert_eq!(validate_confidence(Some(100)).expect("ok"), Some(100));
    }

    #[test]
    fn sticky_notes_are_analyst_and_agent_provenance_is_preserved() {
        let mut data = empty_data(Marking::Unmarked);
        data.entities
            .push(sample_entity(2, Provenance::Collected, "example.com"));
        data.findings
            .push(sample_finding(3, Provenance::Agent, "AI claim"));
        let note = BoardNodeKind::StickyNote {
            title: "Lead".into(),
            body: "check later".into(),
        };
        assert_eq!(
            provenance_for_node_kind(&note, &data).expect("note"),
            Provenance::Analyst
        );
        let finding = BoardNodeKind::Finding {
            finding_id: Uuid::from_u128(3),
        };
        assert_eq!(
            provenance_for_node_kind(&finding, &data).expect("finding"),
            Provenance::Agent
        );
        let entity = BoardNodeKind::Entity {
            entity_id: Uuid::from_u128(2),
        };
        assert_eq!(
            provenance_for_node_kind(&entity, &data).expect("entity"),
            Provenance::Collected
        );
    }

    #[test]
    fn group_reference_must_be_a_group_frame_on_the_same_board() {
        let board_id = Uuid::from_u128(10);
        let group = BoardNode {
            id: Uuid::from_u128(20),
            board_id,
            kind: BoardNodeKind::GroupFrame {
                label: "Cluster".into(),
                width: 200.0,
                height: 120.0,
                color: DEFAULT_GROUP_COLOR.into(),
            },
            x: 0.0,
            y: 0.0,
            pinned: false,
            group_id: None,
            provenance: Provenance::Analyst,
        };
        let note = BoardNode {
            id: Uuid::from_u128(21),
            board_id,
            kind: BoardNodeKind::StickyNote {
                title: "n".into(),
                body: String::new(),
            },
            x: 10.0,
            y: 10.0,
            pinned: false,
            group_id: Some(group.id),
            provenance: Provenance::Analyst,
        };
        assert!(
            validate_group_reference(
                note.id,
                board_id,
                note.group_id,
                &[group.clone(), note.clone()]
            )
            .is_ok()
        );
        assert!(
            validate_group_reference(note.id, board_id, Some(note.id), &[group, note]).is_err()
        );
    }

    #[test]
    fn connector_endpoints_must_share_a_board() {
        let board_a = Uuid::from_u128(10);
        let board_b = Uuid::from_u128(11);
        let left = BoardNode {
            id: Uuid::from_u128(1),
            board_id: board_a,
            kind: BoardNodeKind::StickyNote {
                title: "a".into(),
                body: String::new(),
            },
            x: 0.0,
            y: 0.0,
            pinned: false,
            group_id: None,
            provenance: Provenance::Analyst,
        };
        let right = BoardNode {
            id: Uuid::from_u128(2),
            board_id: board_b,
            kind: BoardNodeKind::StickyNote {
                title: "b".into(),
                body: String::new(),
            },
            x: 40.0,
            y: 0.0,
            pinned: false,
            group_id: None,
            provenance: Provenance::Analyst,
        };
        let error = validate_connector_membership(board_a, left.id, right.id, &[left, right])
            .expect_err("cross-board");
        assert!(error.message.contains("same board"));
    }

    #[test]
    fn tlp_ceiling_redacts_titles_and_notes_without_leaking() {
        let mut data = empty_data(Marking::TlpRed);
        let mut entity = sample_entity(2, Provenance::Collected, "secret-host.example");
        entity.label = "Secret Host".into();
        data.entities.push(entity);
        data.findings.push(sample_finding(
            3,
            Provenance::Agent,
            "classified-ai-finding",
        ));
        let board = sample_board();
        let entity_node = BoardNode {
            id: Uuid::from_u128(30),
            board_id: board.id,
            kind: BoardNodeKind::Entity {
                entity_id: Uuid::from_u128(2),
            },
            x: 12.0,
            y: 24.0,
            pinned: false,
            group_id: None,
            provenance: Provenance::Collected,
        };
        let note = BoardNode {
            id: Uuid::from_u128(31),
            board_id: board.id,
            kind: BoardNodeKind::StickyNote {
                title: "private-note-title".into(),
                body: "private-note-body".into(),
            },
            x: 80.0,
            y: 24.0,
            pinned: false,
            group_id: None,
            provenance: Provenance::Analyst,
        };
        let connector = BoardConnector {
            id: Uuid::from_u128(40),
            board_id: board.id,
            from_node_id: entity_node.id,
            to_node_id: note.id,
            label: "secret-connector-label".into(),
            style: BoardConnectorStyle::Supports,
            provenance: Provenance::Analyst,
            confidence: Some(80),
        };
        let snapshot = hydrate_board_snapshot(
            board,
            vec![note, entity_node],
            vec![connector],
            &data,
            Some(Marking::TlpGreen),
        );
        assert!(snapshot.board_redacted);
        assert!(snapshot.redacted_node_count >= 2);
        let json = board_snapshot_json_for_leak_check(&snapshot).expect("json");
        let svg = snapshot.to_svg();
        for leak in [
            "secret-host.example",
            "Secret Host",
            "classified-ai-finding",
            "secret-finding-details",
            "private-note-title",
            "private-note-body",
            "secret-connector-label",
            "Link chart",
            "analyst board",
        ] {
            assert!(!json.contains(leak), "json leaked {leak}: {json}");
            assert!(!svg.contains(leak), "svg leaked {leak}: {svg}");
        }
        assert!(json.contains(REDACTED_BOARD_TEXT));
        assert!(snapshot.nodes.iter().all(|row| row.redacted));
        assert!(
            snapshot
                .nodes
                .iter()
                .any(|row| row.node.provenance == Provenance::Collected)
        );
        assert!(
            snapshot
                .nodes
                .iter()
                .any(|row| row.node.provenance == Provenance::Analyst)
        );
    }

    #[test]
    fn svg_escapes_xml_special_characters() {
        let data = empty_data(Marking::Unmarked);
        let mut board = sample_board();
        board.title = "Chart <A&B> \"quote\"".into();
        let note = BoardNode {
            id: Uuid::from_u128(31),
            board_id: board.id,
            kind: BoardNodeKind::StickyNote {
                title: "<script>alert(1)</script>".into(),
                body: "a&b".into(),
            },
            x: 0.0,
            y: 0.0,
            pinned: false,
            group_id: None,
            provenance: Provenance::Analyst,
        };
        let snapshot = hydrate_board_snapshot(board, vec![note], Vec::new(), &data, None);
        let svg = snapshot.to_svg();
        assert!(svg.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(svg.contains("Chart &lt;A&amp;B&gt; &quot;quote&quot;"));
        assert!(!svg.contains("<script>alert(1)</script>"));
        let json = snapshot.to_json().expect("json");
        let again = snapshot.to_json().expect("json again");
        assert_eq!(json, again);
        assert_eq!(snapshot.to_svg(), svg);
    }

    #[test]
    fn hydrate_sorts_nodes_and_connectors_by_id() {
        let data = empty_data(Marking::Unmarked);
        let board = sample_board();
        let later = BoardNode {
            id: Uuid::from_u128(50),
            board_id: board.id,
            kind: BoardNodeKind::StickyNote {
                title: "later".into(),
                body: String::new(),
            },
            x: 0.0,
            y: 0.0,
            pinned: false,
            group_id: None,
            provenance: Provenance::Analyst,
        };
        let earlier = BoardNode {
            id: Uuid::from_u128(40),
            board_id: board.id,
            kind: BoardNodeKind::StickyNote {
                title: "earlier".into(),
                body: String::new(),
            },
            x: 20.0,
            y: 0.0,
            pinned: false,
            group_id: None,
            provenance: Provenance::Analyst,
        };
        let snapshot = hydrate_board_snapshot(board, vec![later, earlier], Vec::new(), &data, None);
        assert_eq!(snapshot.nodes[0].node.id, Uuid::from_u128(40));
        assert_eq!(snapshot.nodes[1].node.id, Uuid::from_u128(50));
    }

    #[test]
    fn seed_plan_ranks_by_degree_and_places_a_stable_grid() {
        let mut data = empty_data(Marking::Unmarked);
        data.entities
            .push(sample_entity(2, Provenance::Collected, "hub.example"));
        data.entities
            .push(sample_entity(3, Provenance::Collected, "leaf-a.example"));
        data.entities
            .push(sample_entity(4, Provenance::Analyst, "leaf-b.example"));
        data.relationships.push(crate::model::Relationship {
            id: Uuid::from_u128(90),
            investigation_id: Uuid::from_u128(1),
            seq: 1,
            from_id: Uuid::from_u128(2),
            to_id: Uuid::from_u128(3),
            kind: "resolves_to".into(),
            provenance: Provenance::Collected,
            confidence: crate::model::Confidence::High,
            notes: String::new(),
            source_ids: Vec::new(),
            created_at: now(),
            valid_from: None,
            valid_to: None,
        });
        data.relationships.push(crate::model::Relationship {
            id: Uuid::from_u128(91),
            investigation_id: Uuid::from_u128(1),
            seq: 2,
            from_id: Uuid::from_u128(2),
            to_id: Uuid::from_u128(4),
            kind: "mentions".into(),
            provenance: Provenance::Analyst,
            confidence: crate::model::Confidence::Medium,
            notes: String::new(),
            source_ids: Vec::new(),
            created_at: now(),
            valid_from: None,
            valid_to: None,
        });
        let board_id = Uuid::from_u128(10);
        let first = plan_board_seed(board_id, &data);
        let second = plan_board_seed(board_id, &data);
        assert_eq!(first, second);
        assert_eq!(first.nodes.len(), 3);
        assert_eq!(
            first.nodes[0].kind,
            BoardNodeKind::Entity {
                entity_id: Uuid::from_u128(2)
            }
        );
        assert_eq!(first.nodes[0].x, BOARD_SEED_ORIGIN_X);
        assert_eq!(first.nodes[0].y, BOARD_SEED_ORIGIN_Y);
        assert!(first.nodes.iter().all(|node| node.pinned));
        assert_eq!(first.connectors.len(), 2);
        assert!(validate_board_capacity(MAX_BOARD_NODES, MAX_BOARD_CONNECTORS).is_ok());
        assert!(validate_board_capacity(MAX_BOARD_NODES + 1, 0).is_err());
    }
}
