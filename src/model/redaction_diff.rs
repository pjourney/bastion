//! Interactive TLP redaction and classification diff.
//!
//! Pure domain logic: walks [`InvestigationData`], never touches SQLite, and
//! reuses [`redact_investigation`] so release classification cannot drift from
//! the marking-ceiling engine. Callers apply an optional viewer ceiling
//! **before** the baseline/target comparison so a restricted viewer cannot
//! learn titles, IDs, or details of records above their own ceiling.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::assertion::PropertyAssertion;
use super::common::Provenance;
use super::entity::Entity;
use super::finding::Finding;
use super::marking::{Marking, OBJECT_MARKING_FIELD};
use super::note::Note;
use super::redaction::{effective_marking, marking_from_fields, redact_investigation};
use super::relationship::Relationship;
use super::source::Source;
use super::workspace::InvestigationData;

const GENERIC_NOT_FOUND: &str = "investigation not found";
const NOTE_LABEL_CHARS: usize = 80;
const ALL_KINDS: [RedactionDiffKind; 6] = [
    RedactionDiffKind::Entity,
    RedactionDiffKind::Relationship,
    RedactionDiffKind::Assertion,
    RedactionDiffKind::Finding,
    RedactionDiffKind::Source,
    RedactionDiffKind::Note,
];

/// Unvalidated query parameters for `GET …/redaction-diff`.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct RedactionDiffRequest {
    #[serde(default)]
    pub baseline_tlp: Option<String>,
    #[serde(default)]
    pub target_tlp: Option<String>,
    #[serde(default)]
    pub viewer_max_tlp: Option<String>,
    #[serde(default)]
    pub max_tlp: Option<String>,
    #[serde(default)]
    pub max_marking: Option<String>,
    #[serde(default)]
    pub marking_ceiling: Option<String>,
    #[serde(default)]
    pub kinds: Option<String>,
}

/// Validated redaction-diff specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactionDiffSpec {
    pub baseline_tlp: Marking,
    pub target_tlp: Marking,
    pub viewer_max_tlp: Option<Marking>,
    pub kinds: Vec<RedactionDiffKind>,
}

/// Diff assembly errors mapped by the HTTP layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedactionDiffError {
    BadRequest(String),
    NotFound(String),
}

impl RedactionDiffError {
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::BadRequest(message.into())
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::NotFound(message.into())
    }

    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound(_))
    }
}

impl std::fmt::Display for RedactionDiffError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadRequest(message) | Self::NotFound(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for RedactionDiffError {}

/// Record family included in the classification diff.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionDiffKind {
    Entity,
    Relationship,
    Assertion,
    Finding,
    Source,
    Note,
}

impl RedactionDiffKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Entity => "entity",
            Self::Relationship => "relationship",
            Self::Assertion => "assertion",
            Self::Finding => "finding",
            Self::Source => "source",
            Self::Note => "note",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "entity" | "entities" => Some(Self::Entity),
            "relationship" | "relationships" | "link" | "links" => Some(Self::Relationship),
            "assertion" | "assertions" => Some(Self::Assertion),
            "finding" | "findings" => Some(Self::Finding),
            "source" | "sources" => Some(Self::Source),
            "note" | "notes" => Some(Self::Note),
            _ => None,
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::Entity => 0,
            Self::Relationship => 1,
            Self::Assertion => 2,
            Self::Finding => 3,
            Self::Source => 4,
            Self::Note => 5,
        }
    }
}

/// Release classification for one baseline record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionDiffStatus {
    Kept,
    Withheld,
    Pruned,
    Scrubbed,
}

impl RedactionDiffStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Kept => "kept",
            Self::Withheld => "withheld",
            Self::Pruned => "pruned",
            Self::Scrubbed => "scrubbed",
        }
    }
}

/// Deterministic reason for a classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionDiffReason {
    TlpAboveTarget,
    DanglingEndpointPruned,
    SourceWithheld,
    FieldScrubbed,
    WithinCeiling,
}

impl RedactionDiffReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TlpAboveTarget => "tlp_above_target",
            Self::DanglingEndpointPruned => "dangling_endpoint_pruned",
            Self::SourceWithheld => "source_withheld",
            Self::FieldScrubbed => "field_scrubbed",
            Self::WithinCeiling => "within_ceiling",
        }
    }
}

/// One classified record from the viewer-visible baseline snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionDiffItem {
    pub kind: RedactionDiffKind,
    pub record_id: String,
    pub label: String,
    pub record_tlp: Marking,
    pub provenance: String,
    pub status: RedactionDiffStatus,
    pub reason_code: RedactionDiffReason,
    pub detail: String,
}

/// Counts and release ratio for the classified set.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RedactionDiffSummary {
    pub kept: u64,
    pub withheld: u64,
    pub pruned: u64,
    pub scrubbed: u64,
    pub by_kind: RedactionDiffKindCounts,
    pub release_ready_ratio: f64,
    pub baseline_tlp: Marking,
    pub target_tlp: Marking,
    pub effective_baseline_tlp: Marking,
}

/// Per-kind totals after the optional `kinds` filter.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionDiffKindCounts {
    pub entity: u64,
    pub relationship: u64,
    pub assertion: u64,
    pub finding: u64,
    pub source: u64,
    pub note: u64,
}

/// Full studio payload.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RedactionDiffView {
    pub case_id: String,
    pub case_name: String,
    pub summary: RedactionDiffSummary,
    pub items: Vec<RedactionDiffItem>,
    pub viewer_max_tlp: Option<Marking>,
    pub passive_only: bool,
    pub zero_writeback: bool,
    pub tlp_enforced: bool,
}

/// Parse and validate untrusted query parameters.
///
/// `case_marking` supplies the default baseline when the caller omits one.
pub fn validate_redaction_diff_request(
    request: &RedactionDiffRequest,
    case_marking: Marking,
) -> Result<RedactionDiffSpec, RedactionDiffError> {
    let baseline_tlp = parse_required_or_default(
        request.baseline_tlp.as_deref(),
        case_marking,
        "baseline_tlp",
    )?;
    let target_tlp = parse_required_or_default(
        request.target_tlp.as_deref(),
        Marking::TlpGreen,
        "target_tlp",
    )?;
    let viewer_max_tlp = parse_viewer_ceiling(request)?;
    if target_tlp.exceeds(baseline_tlp) {
        return Err(RedactionDiffError::bad_request(
            "target_tlp exceeds baseline_tlp",
        ));
    }
    let kinds = parse_kinds(request.kinds.as_deref())?;
    Ok(RedactionDiffSpec {
        baseline_tlp,
        target_tlp,
        viewer_max_tlp,
        kinds,
    })
}

/// Build a TLP-safe classification diff for a marking-ceiling release.
pub fn build_redaction_diff(
    data: &InvestigationData,
    spec: &RedactionDiffSpec,
) -> Result<RedactionDiffView, RedactionDiffError> {
    if spec
        .viewer_max_tlp
        .is_some_and(|ceiling| data.investigation.marking.exceeds(ceiling))
    {
        return Err(RedactionDiffError::not_found(GENERIC_NOT_FOUND));
    }
    let visible = match spec.viewer_max_tlp {
        Some(ceiling) => redact_investigation(data, ceiling).0,
        None => data.clone(),
    };
    let effective_baseline_tlp = clamp_to_viewer(spec.baseline_tlp, spec.viewer_max_tlp);
    if spec.target_tlp.exceeds(effective_baseline_tlp) {
        return Err(RedactionDiffError::bad_request(
            "target_tlp exceeds effective baseline_tlp",
        ));
    }
    let (baseline, _) = redact_investigation(&visible, effective_baseline_tlp);
    let (target, _) = redact_investigation(&visible, spec.target_tlp);
    let mut items = classify_baseline_records(&baseline, &target, spec.target_tlp);
    if !spec.kinds.is_empty() {
        let allowed: HashSet<RedactionDiffKind> = spec.kinds.iter().copied().collect();
        items.retain(|item| allowed.contains(&item.kind));
    }
    items.sort_by_key(|item| (item.kind.rank(), item.record_id.clone()));
    let summary = summarize_items(
        &items,
        spec.baseline_tlp,
        spec.target_tlp,
        effective_baseline_tlp,
    );
    Ok(RedactionDiffView {
        case_id: data.investigation.id.to_string(),
        case_name: visible.investigation.name.clone(),
        summary,
        items,
        viewer_max_tlp: spec.viewer_max_tlp,
        passive_only: true,
        zero_writeback: true,
        tlp_enforced: true,
    })
}

/// Serialize a view for leak checks in tests.
pub fn redaction_diff_json_for_leak_check(view: &RedactionDiffView) -> String {
    serde_json::to_string(view).unwrap_or_default()
}

fn parse_required_or_default(
    raw: Option<&str>,
    default: Marking,
    field: &str,
) -> Result<Marking, RedactionDiffError> {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        None => Ok(default),
        Some(value) => Marking::parse(value)
            .map_err(|_| RedactionDiffError::bad_request(format!("invalid {field}"))),
    }
}

fn parse_viewer_ceiling(
    request: &RedactionDiffRequest,
) -> Result<Option<Marking>, RedactionDiffError> {
    let raw = first_nonempty(&[
        request.viewer_max_tlp.as_deref(),
        request.max_tlp.as_deref(),
        request.max_marking.as_deref(),
        request.marking_ceiling.as_deref(),
    ]);
    match raw {
        None => Ok(None),
        Some(value) => Marking::parse(value)
            .map(Some)
            .map_err(|_| RedactionDiffError::bad_request("invalid viewer_max_tlp")),
    }
}

fn first_nonempty<'a>(values: &[Option<&'a str>]) -> Option<&'a str> {
    values
        .iter()
        .copied()
        .flatten()
        .map(str::trim)
        .find(|value| !value.is_empty())
}

fn parse_kinds(raw: Option<&str>) -> Result<Vec<RedactionDiffKind>, RedactionDiffError> {
    let Some(value) = raw.map(str::trim).filter(|item| !item.is_empty()) else {
        return Ok(ALL_KINDS.to_vec());
    };
    let mut kinds = Vec::new();
    for part in value.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(kind) = RedactionDiffKind::parse(trimmed) else {
            return Err(RedactionDiffError::bad_request("invalid kinds"));
        };
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
    }
    if kinds.is_empty() {
        return Err(RedactionDiffError::bad_request("invalid kinds"));
    }
    kinds.sort_by_key(|kind| kind.rank());
    Ok(kinds)
}

fn clamp_to_viewer(baseline: Marking, viewer_max_tlp: Option<Marking>) -> Marking {
    match viewer_max_tlp {
        Some(ceiling) if baseline.exceeds(ceiling) => ceiling,
        _ => baseline,
    }
}

fn classify_baseline_records(
    baseline: &InvestigationData,
    target: &InvestigationData,
    target_tlp: Marking,
) -> Vec<RedactionDiffItem> {
    let target_entities: HashSet<Uuid> = target.entities.iter().map(|entity| entity.id).collect();
    let target_sources: HashSet<Uuid> = target.sources.iter().map(|source| source.id).collect();
    let target_relationships: HashMap<Uuid, &Relationship> = target
        .relationships
        .iter()
        .map(|relationship| (relationship.id, relationship))
        .collect();
    let target_findings: HashMap<Uuid, &Finding> = target
        .findings
        .iter()
        .map(|finding| (finding.id, finding))
        .collect();
    let target_notes: HashSet<Uuid> = target.notes.iter().map(|note| note.id).collect();
    let target_assertions: HashMap<Uuid, &PropertyAssertion> = target
        .property_assertions
        .iter()
        .map(|assertion| (assertion.id, assertion))
        .collect();
    let target_entity_map: HashMap<Uuid, &Entity> = target
        .entities
        .iter()
        .map(|entity| (entity.id, entity))
        .collect();
    let baseline_entities: HashMap<Uuid, &Entity> = baseline
        .entities
        .iter()
        .map(|entity| (entity.id, entity))
        .collect();

    let mut items = Vec::new();
    for entity in &baseline.entities {
        items.push(classify_entity(
            entity,
            baseline.investigation.marking,
            target_entity_map.get(&entity.id).copied(),
        ));
    }
    for source in &baseline.sources {
        items.push(classify_source(
            source,
            baseline.investigation.marking,
            target.sources.iter().find(|item| item.id == source.id),
        ));
    }
    for relationship in &baseline.relationships {
        items.push(classify_relationship(
            relationship,
            baseline.investigation.marking,
            &baseline_entities,
            &target_entities,
            target_relationships.get(&relationship.id).copied(),
        ));
    }
    for assertion in &baseline.property_assertions {
        items.push(classify_assertion(
            assertion,
            baseline.investigation.marking,
            &baseline_entities,
            &target_entities,
            target_assertions.get(&assertion.id).copied(),
        ));
    }
    for finding in &baseline.findings {
        items.push(classify_finding(
            finding,
            baseline,
            target_tlp,
            &target_sources,
            target_findings.get(&finding.id).copied(),
        ));
    }
    for note in &baseline.notes {
        items.push(classify_note(
            note,
            baseline.investigation.marking,
            target_notes.contains(&note.id),
        ));
    }
    items
}

fn classify_entity(
    entity: &Entity,
    case: Marking,
    surviving: Option<&Entity>,
) -> RedactionDiffItem {
    let record_tlp = effective_marking(case, entity.marking());
    match surviving {
        Some(kept) if kept.source_ids != entity.source_ids => scrubbed_item(
            RedactionDiffKind::Entity,
            entity.id,
            entity_label(entity),
            record_tlp,
            entity.provenance,
            "surviving entity lost withheld source references",
        ),
        Some(_) => kept_item(
            RedactionDiffKind::Entity,
            entity.id,
            entity_label(entity),
            record_tlp,
            entity.provenance,
        ),
        None => withheld_item(
            RedactionDiffKind::Entity,
            entity.id,
            entity_label(entity),
            record_tlp,
            entity.provenance,
            RedactionDiffReason::TlpAboveTarget,
            "entity marking exceeds the target release ceiling",
        ),
    }
}

fn classify_source(
    source: &Source,
    case: Marking,
    surviving: Option<&Source>,
) -> RedactionDiffItem {
    let record_tlp = effective_marking(case, marking_from_fields(&source.fields));
    match surviving {
        Some(kept) if kept.page_id != source.page_id => scrubbed_item(
            RedactionDiffKind::Source,
            source.id,
            source.title.clone(),
            record_tlp,
            source.provenance,
            "surviving source lost a withheld page reference",
        ),
        Some(_) => kept_item(
            RedactionDiffKind::Source,
            source.id,
            source.title.clone(),
            record_tlp,
            source.provenance,
        ),
        None => withheld_item(
            RedactionDiffKind::Source,
            source.id,
            source.title.clone(),
            record_tlp,
            source.provenance,
            RedactionDiffReason::TlpAboveTarget,
            "source marking exceeds the target release ceiling",
        ),
    }
}

fn classify_relationship(
    relationship: &Relationship,
    case: Marking,
    entities: &HashMap<Uuid, &Entity>,
    target_entities: &HashSet<Uuid>,
    surviving: Option<&Relationship>,
) -> RedactionDiffItem {
    let from_marking = entities
        .get(&relationship.from_id)
        .map(|entity| entity.marking())
        .unwrap_or(Marking::Unmarked);
    let to_marking = entities
        .get(&relationship.to_id)
        .map(|entity| entity.marking())
        .unwrap_or(Marking::Unmarked);
    let record_tlp = effective_marking(case, from_marking).restrict(to_marking);
    let label = relationship_label(relationship, entities);
    match surviving {
        Some(kept) if kept.source_ids != relationship.source_ids => scrubbed_item(
            RedactionDiffKind::Relationship,
            relationship.id,
            label,
            record_tlp,
            relationship.provenance,
            "surviving relationship lost withheld source references",
        ),
        Some(_) => kept_item(
            RedactionDiffKind::Relationship,
            relationship.id,
            label,
            record_tlp,
            relationship.provenance,
        ),
        None if !target_entities.contains(&relationship.from_id)
            || !target_entities.contains(&relationship.to_id) =>
        {
            withheld_item(
                RedactionDiffKind::Relationship,
                relationship.id,
                label,
                record_tlp,
                relationship.provenance,
                RedactionDiffReason::DanglingEndpointPruned,
                "relationship pruned because an endpoint entity is withheld",
            )
            .with_status(RedactionDiffStatus::Pruned)
        }
        None => withheld_item(
            RedactionDiffKind::Relationship,
            relationship.id,
            label,
            record_tlp,
            relationship.provenance,
            RedactionDiffReason::TlpAboveTarget,
            "relationship marking exceeds the target release ceiling",
        ),
    }
}

fn classify_assertion(
    assertion: &PropertyAssertion,
    case: Marking,
    entities: &HashMap<Uuid, &Entity>,
    target_entities: &HashSet<Uuid>,
    surviving: Option<&PropertyAssertion>,
) -> RedactionDiffItem {
    let entity_marking = entities
        .get(&assertion.entity_id)
        .map(|entity| entity.marking())
        .unwrap_or(Marking::Unmarked);
    let object = if assertion.key == OBJECT_MARKING_FIELD {
        Marking::parse(&assertion.value).unwrap_or(Marking::Unmarked)
    } else {
        entity_marking
    };
    let record_tlp = effective_marking(case, object);
    let label = assertion_label(assertion, entities);
    match surviving {
        Some(kept)
            if kept.source_id != assertion.source_id
                || kept.superseded_by != assertion.superseded_by =>
        {
            scrubbed_item(
                RedactionDiffKind::Assertion,
                assertion.id,
                label,
                record_tlp,
                assertion.provenance,
                "surviving assertion lost a withheld source or successor reference",
            )
        }
        Some(_) => kept_item(
            RedactionDiffKind::Assertion,
            assertion.id,
            label,
            record_tlp,
            assertion.provenance,
        ),
        None if !target_entities.contains(&assertion.entity_id) => withheld_item(
            RedactionDiffKind::Assertion,
            assertion.id,
            label,
            record_tlp,
            assertion.provenance,
            RedactionDiffReason::DanglingEndpointPruned,
            "assertion pruned because its entity is withheld",
        )
        .with_status(RedactionDiffStatus::Pruned),
        None => withheld_item(
            RedactionDiffKind::Assertion,
            assertion.id,
            label,
            record_tlp,
            assertion.provenance,
            RedactionDiffReason::TlpAboveTarget,
            "assertion marking exceeds the target release ceiling",
        ),
    }
}

fn classify_finding(
    finding: &Finding,
    baseline: &InvestigationData,
    target_tlp: Marking,
    target_sources: &HashSet<Uuid>,
    surviving: Option<&Finding>,
) -> RedactionDiffItem {
    let record_tlp = finding_record_tlp(baseline, finding);
    match surviving {
        Some(kept) if kept.source_ids != finding.source_ids => scrubbed_item(
            RedactionDiffKind::Finding,
            finding.id,
            finding.title.clone(),
            record_tlp,
            finding.provenance,
            "surviving finding lost withheld source references",
        ),
        Some(_) => kept_item(
            RedactionDiffKind::Finding,
            finding.id,
            finding.title.clone(),
            record_tlp,
            finding.provenance,
        ),
        None if finding
            .source_ids
            .iter()
            .any(|source_id| !target_sources.contains(source_id)) =>
        {
            withheld_item(
                RedactionDiffKind::Finding,
                finding.id,
                finding.title.clone(),
                record_tlp,
                finding.provenance,
                RedactionDiffReason::SourceWithheld,
                "finding withheld because a cited source exceeds the target ceiling",
            )
        }
        None => withheld_item(
            RedactionDiffKind::Finding,
            finding.id,
            finding.title.clone(),
            record_tlp,
            finding.provenance,
            RedactionDiffReason::TlpAboveTarget,
            if record_tlp.exceeds(target_tlp) {
                "finding marking exceeds the target release ceiling"
            } else {
                "finding exceeds the target release ceiling"
            },
        ),
    }
}

fn classify_note(note: &Note, case: Marking, kept: bool) -> RedactionDiffItem {
    let record_tlp = effective_marking(case, note.marking);
    if kept {
        kept_item(
            RedactionDiffKind::Note,
            note.id,
            note_label(note),
            record_tlp,
            note.provenance,
        )
    } else {
        withheld_item(
            RedactionDiffKind::Note,
            note.id,
            note_label(note),
            record_tlp,
            note.provenance,
            RedactionDiffReason::TlpAboveTarget,
            "note marking exceeds the target release ceiling",
        )
    }
}

fn finding_record_tlp(data: &InvestigationData, finding: &Finding) -> Marking {
    let case = data.investigation.marking;
    let mut marking = effective_marking(case, finding.marking);
    for source_id in &finding.source_ids {
        if let Some(source) = data.sources.iter().find(|source| source.id == *source_id) {
            marking = marking.restrict(marking_from_fields(&source.fields));
        }
        for entity in data
            .entities
            .iter()
            .filter(|entity| entity.source_ids.contains(source_id))
        {
            marking = marking.restrict(entity.marking());
        }
    }
    marking
}

fn kept_item(
    kind: RedactionDiffKind,
    id: Uuid,
    label: String,
    record_tlp: Marking,
    provenance: Provenance,
) -> RedactionDiffItem {
    RedactionDiffItem {
        kind,
        record_id: id.to_string(),
        label,
        record_tlp,
        provenance: provenance.badge().to_string(),
        status: RedactionDiffStatus::Kept,
        reason_code: RedactionDiffReason::WithinCeiling,
        detail: "record remains within the target release ceiling".into(),
    }
}

fn withheld_item(
    kind: RedactionDiffKind,
    id: Uuid,
    label: String,
    record_tlp: Marking,
    provenance: Provenance,
    reason_code: RedactionDiffReason,
    detail: &str,
) -> RedactionDiffItem {
    RedactionDiffItem {
        kind,
        record_id: id.to_string(),
        label,
        record_tlp,
        provenance: provenance.badge().to_string(),
        status: RedactionDiffStatus::Withheld,
        reason_code,
        detail: detail.into(),
    }
}

fn scrubbed_item(
    kind: RedactionDiffKind,
    id: Uuid,
    label: String,
    record_tlp: Marking,
    provenance: Provenance,
    detail: &str,
) -> RedactionDiffItem {
    RedactionDiffItem {
        kind,
        record_id: id.to_string(),
        label,
        record_tlp,
        provenance: provenance.badge().to_string(),
        status: RedactionDiffStatus::Scrubbed,
        reason_code: RedactionDiffReason::FieldScrubbed,
        detail: detail.into(),
    }
}

impl RedactionDiffItem {
    fn with_status(mut self, status: RedactionDiffStatus) -> Self {
        self.status = status;
        self
    }
}

fn entity_label(entity: &Entity) -> String {
    if entity.label.trim().is_empty() {
        entity.value.clone()
    } else {
        entity.label.clone()
    }
}

fn relationship_label(relationship: &Relationship, entities: &HashMap<Uuid, &Entity>) -> String {
    let from = entities
        .get(&relationship.from_id)
        .map(|entity| entity_label(entity))
        .unwrap_or_else(|| relationship.from_id.to_string());
    let to = entities
        .get(&relationship.to_id)
        .map(|entity| entity_label(entity))
        .unwrap_or_else(|| relationship.to_id.to_string());
    format!("{from} -{}-> {to}", relationship.kind)
}

fn assertion_label(assertion: &PropertyAssertion, entities: &HashMap<Uuid, &Entity>) -> String {
    let entity = entities
        .get(&assertion.entity_id)
        .map(|item| entity_label(item))
        .unwrap_or_else(|| assertion.entity_id.to_string());
    format!("{entity}.{}={}", assertion.key, assertion.value)
}

fn note_label(note: &Note) -> String {
    let trimmed = note.body.trim();
    if trimmed.chars().count() <= NOTE_LABEL_CHARS {
        return trimmed.to_string();
    }
    trimmed.chars().take(NOTE_LABEL_CHARS).collect()
}

fn summarize_items(
    items: &[RedactionDiffItem],
    baseline_tlp: Marking,
    target_tlp: Marking,
    effective_baseline_tlp: Marking,
) -> RedactionDiffSummary {
    let mut summary = RedactionDiffSummary {
        kept: 0,
        withheld: 0,
        pruned: 0,
        scrubbed: 0,
        by_kind: RedactionDiffKindCounts::default(),
        release_ready_ratio: 1.0,
        baseline_tlp,
        target_tlp,
        effective_baseline_tlp,
    };
    for item in items {
        match item.status {
            RedactionDiffStatus::Kept => summary.kept += 1,
            RedactionDiffStatus::Withheld => summary.withheld += 1,
            RedactionDiffStatus::Pruned => summary.pruned += 1,
            RedactionDiffStatus::Scrubbed => summary.scrubbed += 1,
        }
        match item.kind {
            RedactionDiffKind::Entity => summary.by_kind.entity += 1,
            RedactionDiffKind::Relationship => summary.by_kind.relationship += 1,
            RedactionDiffKind::Assertion => summary.by_kind.assertion += 1,
            RedactionDiffKind::Finding => summary.by_kind.finding += 1,
            RedactionDiffKind::Source => summary.by_kind.source += 1,
            RedactionDiffKind::Note => summary.by_kind.note += 1,
        }
    }
    let total = summary.kept + summary.withheld + summary.pruned + summary.scrubbed;
    summary.release_ready_ratio = if total == 0 {
        1.0
    } else {
        (summary.kept + summary.scrubbed) as f64 / total as f64
    };
    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        Confidence, EntityKind, Investigation, PropertyAssertion, Relationship, SourceKind, now,
    };

    const CANARY_RED: &str = "CANARY_RED_DIFF_99";
    const CANARY_AMBER: &str = "CANARY_AMBER_DIFF_99";

    fn case_marking(marking: Marking) -> Investigation {
        let timestamp = now();
        Investigation {
            id: Uuid::from_u128(1),
            name: "Diff fixture".into(),
            description: String::new(),
            tags: Vec::new(),
            marking,
            created_at: timestamp,
            updated_at: timestamp,
        }
    }

    fn entity(id: u128, value: &str, marking: Marking) -> Entity {
        let timestamp = now();
        let mut fields = crate::model::Fields::new();
        if marking != Marking::Unmarked {
            fields.set(OBJECT_MARKING_FIELD, marking.as_str());
        }
        Entity {
            id: Uuid::from_u128(id),
            investigation_id: Uuid::from_u128(1),
            seq: id as i64,
            kind: EntityKind::Domain,
            value: value.into(),
            label: String::new(),
            notes: String::new(),
            provenance: Provenance::Analyst,
            fields,
            source_ids: Vec::new(),
            created_at: timestamp,
            updated_at: timestamp,
        }
    }

    fn source(id: u128, title: &str, marking: Marking) -> Source {
        let timestamp = now();
        let mut fields = crate::model::Fields::new();
        if marking != Marking::Unmarked {
            fields.set(OBJECT_MARKING_FIELD, marking.as_str());
        }
        Source {
            id: Uuid::from_u128(id),
            investigation_id: Uuid::from_u128(1),
            seq: id as i64,
            kind: SourceKind::Manual,
            title: title.into(),
            url: None,
            retrieved_at: timestamp,
            last_seen_at: None,
            published_at: None,
            author: None,
            collector: None,
            content_hash: None,
            snapshot_path: None,
            content: title.into(),
            fields,
            notes: String::new(),
            provenance: Provenance::External,
            page_id: None,
            job_id: None,
            admiralty: None,
        }
    }

    fn fixture() -> InvestigationData {
        let timestamp = now();
        let mut data = InvestigationData::empty(case_marking(Marking::TlpClear));
        let mut green = entity(11, "green.example", Marking::TlpGreen);
        let amber = entity(12, CANARY_AMBER, Marking::TlpAmber);
        let red = entity(13, CANARY_RED, Marking::TlpRed);
        let source_green = source(21, "green source", Marking::TlpGreen);
        let source_amber = source(22, &format!("amber {CANARY_AMBER}"), Marking::TlpAmber);
        let source_red = source(23, &format!("red {CANARY_RED}"), Marking::TlpRed);
        green.source_ids = vec![source_green.id, source_amber.id];
        data.entities = vec![green.clone(), amber.clone(), red.clone()];
        data.sources = vec![
            source_green.clone(),
            source_amber.clone(),
            source_red.clone(),
        ];
        data.relationships = vec![
            Relationship {
                id: Uuid::from_u128(31),
                investigation_id: data.investigation.id,
                seq: 1,
                from_id: green.id,
                to_id: amber.id,
                kind: "mentions".into(),
                provenance: Provenance::Analyst,
                confidence: Confidence::Medium,
                notes: String::new(),
                source_ids: vec![source_green.id],
                created_at: timestamp,
                valid_from: None,
                valid_to: None,
            },
            Relationship {
                id: Uuid::from_u128(32),
                investigation_id: data.investigation.id,
                seq: 2,
                from_id: amber.id,
                to_id: red.id,
                kind: "alias_of".into(),
                provenance: Provenance::Analyst,
                confidence: Confidence::Low,
                notes: String::new(),
                source_ids: vec![source_red.id],
                created_at: timestamp,
                valid_from: None,
                valid_to: None,
            },
        ];
        data.findings = vec![
            Finding {
                id: Uuid::from_u128(41),
                investigation_id: data.investigation.id,
                seq: 1,
                page_id: None,
                title: "green finding".into(),
                details: "ok".into(),
                confidence: Confidence::High,
                provenance: Provenance::Analyst,
                source_ids: vec![source_green.id],
                marking: Marking::TlpGreen,
                admiralty: None,
                created_at: timestamp,
                updated_at: timestamp,
            },
            Finding {
                id: Uuid::from_u128(42),
                investigation_id: data.investigation.id,
                seq: 2,
                page_id: None,
                title: format!("amber finding {CANARY_AMBER}"),
                details: CANARY_AMBER.into(),
                confidence: Confidence::Medium,
                provenance: Provenance::Analyst,
                source_ids: vec![source_amber.id],
                marking: Marking::TlpAmber,
                admiralty: None,
                created_at: timestamp,
                updated_at: timestamp,
            },
        ];
        data.notes = vec![
            Note {
                id: Uuid::from_u128(51),
                investigation_id: data.investigation.id,
                seq: 1,
                page_id: None,
                body: "green note".into(),
                provenance: Provenance::Analyst,
                marking: Marking::TlpGreen,
                created_at: timestamp,
                updated_at: timestamp,
            },
            Note {
                id: Uuid::from_u128(52),
                investigation_id: data.investigation.id,
                seq: 2,
                page_id: None,
                body: format!("amber note {CANARY_AMBER}"),
                provenance: Provenance::Analyst,
                marking: Marking::TlpAmber,
                created_at: timestamp,
                updated_at: timestamp,
            },
        ];
        data.property_assertions = vec![
            PropertyAssertion {
                id: Uuid::from_u128(71),
                investigation_id: data.investigation.id,
                entity_id: green.id,
                key: "registrar".into(),
                value: "green-reg".into(),
                provenance: Provenance::Analyst,
                confidence: Confidence::High,
                source_id: Some(source_amber.id),
                asserted_by: "analyst".into(),
                asserted_at: timestamp,
                superseded_at: None,
                superseded_by: None,
                valid_from: None,
                valid_to: None,
                admiralty: None,
            },
            PropertyAssertion {
                id: Uuid::from_u128(72),
                investigation_id: data.investigation.id,
                entity_id: amber.id,
                key: "secret".into(),
                value: CANARY_AMBER.into(),
                provenance: Provenance::Analyst,
                confidence: Confidence::High,
                source_id: Some(source_amber.id),
                asserted_by: "analyst".into(),
                asserted_at: timestamp,
                superseded_at: None,
                superseded_by: None,
                valid_from: None,
                valid_to: None,
                admiralty: None,
            },
        ];
        data
    }

    fn spec(baseline: Marking, target: Marking) -> RedactionDiffSpec {
        RedactionDiffSpec {
            baseline_tlp: baseline,
            target_tlp: target,
            viewer_max_tlp: None,
            kinds: ALL_KINDS.to_vec(),
        }
    }

    fn item(view: &RedactionDiffView, kind: RedactionDiffKind, id: u128) -> &RedactionDiffItem {
        let record_id = Uuid::from_u128(id).to_string();
        view.items
            .iter()
            .find(|item| item.kind == kind && item.record_id == record_id)
            .expect("classified item")
    }

    #[test]
    fn red_to_green_classifies_kept_withheld_pruned_and_scrubbed() {
        let view = build_redaction_diff(&fixture(), &spec(Marking::TlpRed, Marking::TlpGreen))
            .expect("diff");
        assert_eq!(
            item(&view, RedactionDiffKind::Entity, 11).status,
            RedactionDiffStatus::Scrubbed
        );
        assert_eq!(
            item(&view, RedactionDiffKind::Entity, 11).reason_code,
            RedactionDiffReason::FieldScrubbed
        );
        assert_eq!(
            item(&view, RedactionDiffKind::Entity, 12).status,
            RedactionDiffStatus::Withheld
        );
        assert_eq!(
            item(&view, RedactionDiffKind::Relationship, 31).status,
            RedactionDiffStatus::Pruned
        );
        assert_eq!(
            item(&view, RedactionDiffKind::Relationship, 31).reason_code,
            RedactionDiffReason::DanglingEndpointPruned
        );
        assert_eq!(
            item(&view, RedactionDiffKind::Finding, 42).reason_code,
            RedactionDiffReason::SourceWithheld
        );
        assert_eq!(
            item(&view, RedactionDiffKind::Assertion, 71).status,
            RedactionDiffStatus::Scrubbed
        );
        assert_eq!(
            item(&view, RedactionDiffKind::Assertion, 72).status,
            RedactionDiffStatus::Pruned
        );
        assert_eq!(
            item(&view, RedactionDiffKind::Note, 51).status,
            RedactionDiffStatus::Kept
        );
        assert!(view.summary.withheld >= 1);
        assert!(view.summary.pruned >= 1);
        assert!(view.summary.release_ready_ratio < 1.0);
        assert_eq!(view.summary.effective_baseline_tlp, Marking::TlpRed);
    }

    #[test]
    fn equal_ceilings_keep_every_visible_record() {
        let view = build_redaction_diff(&fixture(), &spec(Marking::TlpAmber, Marking::TlpAmber))
            .expect("diff");
        assert!(
            view.items
                .iter()
                .all(|item| item.status == RedactionDiffStatus::Kept)
        );
        assert_eq!(view.summary.release_ready_ratio, 1.0);
        assert_eq!(view.summary.withheld, 0);
        assert_eq!(view.summary.pruned, 0);
    }

    #[test]
    fn inverted_target_is_rejected() {
        let error = validate_redaction_diff_request(
            &RedactionDiffRequest {
                baseline_tlp: Some("tlp:green".into()),
                target_tlp: Some("tlp:red".into()),
                ..RedactionDiffRequest::default()
            },
            Marking::TlpRed,
        )
        .expect_err("inverted");
        assert!(matches!(error, RedactionDiffError::BadRequest(_)));
    }

    #[test]
    fn invalid_tlp_and_kinds_are_rejected() {
        let invalid_tlp = validate_redaction_diff_request(
            &RedactionDiffRequest {
                baseline_tlp: Some("tlp:purple".into()),
                target_tlp: Some("tlp:green".into()),
                ..RedactionDiffRequest::default()
            },
            Marking::TlpRed,
        )
        .expect_err("bad tlp");
        assert!(invalid_tlp.to_string().contains("invalid baseline_tlp"));
        let invalid_kinds = validate_redaction_diff_request(
            &RedactionDiffRequest {
                kinds: Some("widget".into()),
                ..RedactionDiffRequest::default()
            },
            Marking::TlpRed,
        )
        .expect_err("bad kinds");
        assert!(invalid_kinds.to_string().contains("invalid kinds"));
    }

    #[test]
    fn viewer_ceiling_hides_above_ceiling_records_before_diff() {
        let mut request_spec = spec(Marking::TlpRed, Marking::TlpGreen);
        request_spec.viewer_max_tlp = Some(Marking::TlpGreen);
        let view = build_redaction_diff(&fixture(), &request_spec).expect("diff");
        let json = redaction_diff_json_for_leak_check(&view);
        assert!(!json.contains(CANARY_RED));
        assert!(!json.contains(CANARY_AMBER));
        assert_eq!(view.summary.effective_baseline_tlp, Marking::TlpGreen);
        assert!(
            view.items
                .iter()
                .all(|item| item.record_tlp.sensitivity_rank()
                    <= Marking::TlpGreen.sensitivity_rank())
        );
    }

    #[test]
    fn items_are_deterministically_ordered() {
        let view = build_redaction_diff(&fixture(), &spec(Marking::TlpRed, Marking::TlpAmber))
            .expect("diff");
        let mut expected = view.items.clone();
        expected.sort_by_key(|item| (item.kind.rank(), item.record_id.clone()));
        assert_eq!(view.items, expected);
        let kinds: Vec<_> = view.items.iter().map(|item| item.kind).collect();
        let mut ranked = kinds.clone();
        ranked.sort_by_key(|kind| kind.rank());
        assert_eq!(kinds, ranked);
    }

    #[test]
    fn kinds_filter_limits_rows_and_counts() {
        let mut filtered = spec(Marking::TlpRed, Marking::TlpGreen);
        filtered.kinds = vec![RedactionDiffKind::Entity];
        let view = build_redaction_diff(&fixture(), &filtered).expect("diff");
        assert!(
            view.items
                .iter()
                .all(|item| item.kind == RedactionDiffKind::Entity)
        );
        assert_eq!(view.summary.by_kind.entity, view.items.len() as u64);
        assert_eq!(view.summary.by_kind.finding, 0);
    }

    #[test]
    fn above_ceiling_investigation_is_not_found() {
        let mut data = fixture();
        data.investigation.marking = Marking::TlpRed;
        let mut request_spec = spec(Marking::TlpRed, Marking::TlpGreen);
        request_spec.viewer_max_tlp = Some(Marking::TlpGreen);
        let error = build_redaction_diff(&data, &request_spec).expect_err("hidden case");
        assert!(error.is_not_found());
    }
}
