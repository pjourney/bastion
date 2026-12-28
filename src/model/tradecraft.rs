//! Key Assumptions Check (KAC) and Indicators & Warnings (I&W) tradecraft.
//!
//! Pure domain types and deterministic passive evaluation. Callers load a case
//! snapshot, apply an optional TLP ceiling, then evaluate warning indicators
//! against collected / extracted / analyst records already in the investigation.
//! Evaluation never opens a network connection, never spawns a process, never
//! writes assumption status, and never promotes AI inference to collected fact.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::common::{Provenance, Timestamp};
use super::entity::EntityKind;
use super::investigation::Investigation;
use super::marking::Marking;
use super::redaction::{effective_marking, redact_investigation};
use super::workspace::InvestigationData;

/// Maximum trimmed assumption statement length.
pub const MAX_ASSUMPTION_STATEMENT_CHARS: usize = 2_000;

/// Maximum trimmed assumption rationale length.
pub const MAX_ASSUMPTION_RATIONALE_CHARS: usize = 4_000;

/// Maximum trimmed indicator title length.
pub const MAX_INDICATOR_TITLE_CHARS: usize = 200;

/// Maximum trimmed indicator description length.
pub const MAX_INDICATOR_DESCRIPTION_CHARS: usize = 4_000;

/// Maximum trimmed matcher substring / kind / tag / predicate length.
pub const MAX_INDICATOR_RULE_CHARS: usize = 200;

/// Placeholder written when a TLP ceiling withholds an entire case.
pub const REDACTED_TRADECRAFT_TEXT: &str = "[REDACTED]";

/// Domain error for illegal tradecraft state at a trust boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TradecraftError {
    pub message: String,
}

impl TradecraftError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for TradecraftError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for TradecraftError {}

/// How sensitive a key assumption is to the analytic line.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum AssumptionSensitivity {
    Low,
    #[default]
    Medium,
    High,
    Critical,
}

impl AssumptionSensitivity {
    pub const ALL: [AssumptionSensitivity; 4] = [
        AssumptionSensitivity::Low,
        AssumptionSensitivity::Medium,
        AssumptionSensitivity::High,
        AssumptionSensitivity::Critical,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn parse(value: &str) -> Result<Self, TradecraftError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Self::Low),
            "medium" | "med" | "moderate" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" | "crit" => Ok(Self::Critical),
            other => Err(TradecraftError::new(format!(
                "unknown assumption sensitivity {other:?}; use low, medium, high, or critical"
            ))),
        }
    }
}

impl fmt::Display for AssumptionSensitivity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Analyst-owned status of a key assumption. Evaluation never writes this field.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum AssumptionStatus {
    Supported,
    #[default]
    Unverified,
    Fragile,
    Broken,
    Retired,
}

impl AssumptionStatus {
    pub const ALL: [AssumptionStatus; 5] = [
        AssumptionStatus::Supported,
        AssumptionStatus::Unverified,
        AssumptionStatus::Fragile,
        AssumptionStatus::Broken,
        AssumptionStatus::Retired,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::Unverified => "unverified",
            Self::Fragile => "fragile",
            Self::Broken => "broken",
            Self::Retired => "retired",
        }
    }

    pub fn parse(value: &str) -> Result<Self, TradecraftError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "supported" | "support" => Ok(Self::Supported),
            "unverified" | "unverified_assumption" => Ok(Self::Unverified),
            "fragile" => Ok(Self::Fragile),
            "broken" => Ok(Self::Broken),
            "retired" | "retire" => Ok(Self::Retired),
            other => Err(TradecraftError::new(format!(
                "unknown assumption status {other:?}; use supported, unverified, fragile, broken, or retired"
            ))),
        }
    }

    pub fn is_broken_or_fragile(self) -> bool {
        matches!(self, Self::Broken | Self::Fragile)
    }
}

impl fmt::Display for AssumptionStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Severity of a warning indicator.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IndicatorSeverity {
    Info,
    #[default]
    Watch,
    Warning,
    Critical,
}

impl IndicatorSeverity {
    pub const ALL: [IndicatorSeverity; 4] = [
        IndicatorSeverity::Info,
        IndicatorSeverity::Watch,
        IndicatorSeverity::Warning,
        IndicatorSeverity::Critical,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Watch => "watch",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    pub fn parse(value: &str) -> Result<Self, TradecraftError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "info" | "informational" => Ok(Self::Info),
            "watch" => Ok(Self::Watch),
            "warning" | "warn" => Ok(Self::Warning),
            "critical" | "crit" => Ok(Self::Critical),
            other => Err(TradecraftError::new(format!(
                "unknown indicator severity {other:?}; use info, watch, warning, or critical"
            ))),
        }
    }
}

impl fmt::Display for IndicatorSeverity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Whether a triggered indicator supports or challenges the linked assumption.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IndicatorDirection {
    #[default]
    Confirms,
    Refutes,
}

impl IndicatorDirection {
    pub const ALL: [IndicatorDirection; 2] =
        [IndicatorDirection::Confirms, IndicatorDirection::Refutes];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Confirms => "confirms",
            Self::Refutes => "refutes",
        }
    }

    pub fn parse(value: &str) -> Result<Self, TradecraftError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "confirms" | "confirm" | "supports" => Ok(Self::Confirms),
            "refutes" | "refute" | "contradicts" => Ok(Self::Refutes),
            other => Err(TradecraftError::new(format!(
                "unknown indicator direction {other:?}; use confirms or refutes"
            ))),
        }
    }
}

impl fmt::Display for IndicatorDirection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Strongly typed passive matcher. Shell, network, and active probes are not representable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IndicatorRule {
    EntityKindCountAtLeast {
        entity_kind: String,
        min_count: u32,
    },
    AssertionPredicateContains {
        predicate: String,
        value_substring: String,
    },
    EntityLabelMatches {
        substring: String,
    },
    FindingTagPresent {
        tag: String,
    },
    ProvenanceCountAtLeast {
        provenance: Provenance,
        min_count: u32,
    },
}

impl IndicatorRule {
    pub fn kind_key(&self) -> &'static str {
        match self {
            Self::EntityKindCountAtLeast { .. } => "entity_kind_count_at_least",
            Self::AssertionPredicateContains { .. } => "assertion_predicate_contains",
            Self::EntityLabelMatches { .. } => "entity_label_matches",
            Self::FindingTagPresent { .. } => "finding_tag_present",
            Self::ProvenanceCountAtLeast { .. } => "provenance_count_at_least",
        }
    }

    pub fn validate(&self) -> Result<(), TradecraftError> {
        match self {
            Self::EntityKindCountAtLeast {
                entity_kind,
                min_count,
            } => {
                validate_rule_token(entity_kind, "entity_kind")?;
                validate_min_count(*min_count)
            }
            Self::AssertionPredicateContains {
                predicate,
                value_substring,
            } => {
                validate_rule_token(predicate, "predicate")?;
                validate_rule_token(value_substring, "value_substring")
            }
            Self::EntityLabelMatches { substring } => validate_rule_token(substring, "substring"),
            Self::FindingTagPresent { tag } => validate_rule_token(tag, "tag"),
            Self::ProvenanceCountAtLeast { min_count, .. } => validate_min_count(*min_count),
        }
    }
}

/// One persisted key assumption. Provenance is always [`Provenance::Analyst`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KeyAssumption {
    pub id: Uuid,
    pub investigation_id: Uuid,
    pub statement: String,
    pub rationale: String,
    pub sensitivity: AssumptionSensitivity,
    pub confidence: u8,
    pub status: AssumptionStatus,
    pub marking: Marking,
    pub provenance: Provenance,
    pub linked_finding_ids: Vec<Uuid>,
    pub linked_entity_ids: Vec<Uuid>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// One persisted warning indicator. Provenance is always [`Provenance::Analyst`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WarningIndicator {
    pub id: Uuid,
    pub investigation_id: Uuid,
    pub assumption_id: Option<Uuid>,
    pub title: String,
    pub description: String,
    pub severity: IndicatorSeverity,
    pub direction: IndicatorDirection,
    pub rule: IndicatorRule,
    pub marking: Marking,
    pub provenance: Provenance,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// Result of evaluating one indicator against a (possibly redacted) case snapshot.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IndicatorEvaluation {
    pub indicator_id: Uuid,
    pub assumption_id: Option<Uuid>,
    pub title: String,
    pub severity: IndicatorSeverity,
    pub direction: IndicatorDirection,
    pub triggered: bool,
    pub matched_record_ids: Vec<String>,
    pub matched_provenances: Vec<Provenance>,
    pub evidence_summary: String,
    /// True when a `Refutes` indicator triggered. Status is never auto-updated.
    pub review_recommended: bool,
}

/// Aggregate counts for a tradecraft evaluation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TradecraftSummary {
    pub total_assumptions: usize,
    pub broken_or_fragile_count: usize,
    pub critical_unverified_count: usize,
    pub triggered_warnings_count: usize,
    pub refuting_triggers_count: usize,
}

/// Deterministic evaluation report. Assumption status is never mutated here.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TradecraftReport {
    pub investigation_id: Uuid,
    pub investigation_name: String,
    pub withheld: bool,
    pub assumptions: Vec<KeyAssumption>,
    pub indicators: Vec<WarningIndicator>,
    pub evaluations: Vec<IndicatorEvaluation>,
    pub summary: TradecraftSummary,
    pub review_recommended: bool,
}

/// Assumptions and indicators visible under an optional TLP ceiling.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TradecraftListing {
    pub investigation_id: Uuid,
    pub investigation_name: String,
    pub withheld: bool,
    pub assumptions: Vec<KeyAssumption>,
    pub indicators: Vec<WarningIndicator>,
}

/// Validates confidence at the CLI / store / JSON boundary.
pub fn validate_assumption_confidence(confidence: u8) -> Result<u8, TradecraftError> {
    if confidence > 100 {
        return Err(TradecraftError::new("confidence must be between 0 and 100"));
    }
    Ok(confidence)
}

/// Parses a confidence integer, rejecting values outside `0..=100`.
pub fn parse_assumption_confidence(value: i64) -> Result<u8, TradecraftError> {
    if !(0..=100).contains(&value) {
        return Err(TradecraftError::new("confidence must be between 0 and 100"));
    }
    u8::try_from(value).map_err(|_| TradecraftError::new("confidence must be between 0 and 100"))
}

pub fn validate_assumption_statement(statement: &str) -> Result<String, TradecraftError> {
    validate_required_text(
        statement,
        "assumption statement",
        MAX_ASSUMPTION_STATEMENT_CHARS,
    )
}

pub fn validate_assumption_rationale(rationale: &str) -> Result<String, TradecraftError> {
    validate_optional_text(
        rationale,
        "assumption rationale",
        MAX_ASSUMPTION_RATIONALE_CHARS,
    )
}

pub fn validate_indicator_title(title: &str) -> Result<String, TradecraftError> {
    validate_required_text(title, "indicator title", MAX_INDICATOR_TITLE_CHARS)
}

pub fn validate_indicator_description(description: &str) -> Result<String, TradecraftError> {
    validate_optional_text(
        description,
        "indicator description",
        MAX_INDICATOR_DESCRIPTION_CHARS,
    )
}

/// Parses `--rule-json` at the CLI boundary. Unknown types and active probes fail closed.
pub fn parse_indicator_rule_json(raw: &str) -> Result<IndicatorRule, TradecraftError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TradecraftError::new("rule JSON must not be empty"));
    }
    let rule: IndicatorRule = serde_json::from_str(trimmed).map_err(|error| {
        TradecraftError::new(format!(
            "invalid indicator rule JSON: {error}; use a passive matcher such as entity_kind_count_at_least"
        ))
    })?;
    rule.validate()?;
    Ok(rule)
}

/// Locks analyst-authored tradecraft records to [`Provenance::Analyst`].
pub fn tradecraft_provenance() -> Provenance {
    Provenance::Analyst
}

/// True when `assumption_id` is unset or belongs to `investigation_id`.
pub fn assumption_belongs_to_investigation(
    assumption: &KeyAssumption,
    investigation_id: Uuid,
) -> bool {
    assumption.investigation_id == investigation_id
}

/// Filters assumptions and indicators to those visible under `max_tlp`.
///
/// When the investigation itself exceeds the ceiling, the listing is withheld
/// and no titles, statements, or ids leak.
pub fn list_tradecraft(
    investigation: &Investigation,
    assumptions: &[KeyAssumption],
    indicators: &[WarningIndicator],
    max_tlp: Option<Marking>,
) -> TradecraftListing {
    if case_exceeds_ceiling(investigation, max_tlp) {
        return TradecraftListing {
            investigation_id: investigation.id,
            investigation_name: REDACTED_TRADECRAFT_TEXT.to_string(),
            withheld: true,
            assumptions: Vec::new(),
            indicators: Vec::new(),
        };
    }
    let mut visible_assumptions = filter_assumptions(investigation.marking, assumptions, max_tlp);
    let mut visible_indicators = filter_indicators(investigation.marking, indicators, max_tlp);
    visible_assumptions.sort_by_key(|assumption| assumption.id);
    visible_indicators.sort_by_key(|indicator| indicator.id);
    TradecraftListing {
        investigation_id: investigation.id,
        investigation_name: investigation.name.clone(),
        withheld: false,
        assumptions: visible_assumptions,
        indicators: visible_indicators,
    }
}

/// Evaluates every visible indicator strictly passively against collected case records.
///
/// When `max_tlp` is supplied, the investigation is redacted and assumptions /
/// indicators above the ceiling are dropped **before** matching so withheld
/// records never appear in `matched_record_ids`, `evidence_summary`, or titles.
pub fn evaluate_indicators(
    data: &InvestigationData,
    assumptions: &[KeyAssumption],
    indicators: &[WarningIndicator],
    max_tlp: Option<Marking>,
) -> TradecraftReport {
    let investigation = &data.investigation;
    if case_exceeds_ceiling(investigation, max_tlp) {
        return withheld_report(investigation.id);
    }
    let snapshot = match max_tlp {
        Some(ceiling) => redact_investigation(data, ceiling).0,
        None => data.clone(),
    };
    let listing = list_tradecraft(&snapshot.investigation, assumptions, indicators, max_tlp);
    let mut evaluations: Vec<IndicatorEvaluation> = listing
        .indicators
        .iter()
        .map(|indicator| evaluate_one_indicator(indicator, &snapshot))
        .collect();
    evaluations.sort_by_key(|evaluation| evaluation.indicator_id);
    let summary = summarize_tradecraft(&listing.assumptions, &evaluations);
    let review_recommended = evaluations
        .iter()
        .any(|evaluation| evaluation.review_recommended);
    TradecraftReport {
        investigation_id: listing.investigation_id,
        investigation_name: listing.investigation_name,
        withheld: false,
        assumptions: listing.assumptions,
        indicators: listing.indicators,
        evaluations,
        summary,
        review_recommended,
    }
}

/// JSON used by tests to assert withheld strings never appear in a report.
pub fn tradecraft_json_for_leak_check(report: &TradecraftReport) -> String {
    serde_json::to_string(report).unwrap_or_default()
}

fn withheld_report(investigation_id: Uuid) -> TradecraftReport {
    TradecraftReport {
        investigation_id,
        investigation_name: REDACTED_TRADECRAFT_TEXT.to_string(),
        withheld: true,
        assumptions: Vec::new(),
        indicators: Vec::new(),
        evaluations: Vec::new(),
        summary: TradecraftSummary::default(),
        review_recommended: false,
    }
}

fn case_exceeds_ceiling(investigation: &Investigation, max_tlp: Option<Marking>) -> bool {
    max_tlp.is_some_and(|ceiling| investigation.marking.exceeds(ceiling))
}

fn filter_assumptions(
    case_marking: Marking,
    assumptions: &[KeyAssumption],
    max_tlp: Option<Marking>,
) -> Vec<KeyAssumption> {
    assumptions
        .iter()
        .filter(|assumption| record_visible(case_marking, assumption.marking, max_tlp))
        .cloned()
        .collect()
}

fn filter_indicators(
    case_marking: Marking,
    indicators: &[WarningIndicator],
    max_tlp: Option<Marking>,
) -> Vec<WarningIndicator> {
    indicators
        .iter()
        .filter(|indicator| record_visible(case_marking, indicator.marking, max_tlp))
        .cloned()
        .collect()
}

fn record_visible(
    case_marking: Marking,
    object_marking: Marking,
    max_tlp: Option<Marking>,
) -> bool {
    match max_tlp {
        None => true,
        Some(ceiling) => !effective_marking(case_marking, object_marking).exceeds(ceiling),
    }
}

fn evaluate_one_indicator(
    indicator: &WarningIndicator,
    data: &InvestigationData,
) -> IndicatorEvaluation {
    let matched = match_rule(&indicator.rule, data);
    let triggered = matched.triggered;
    let review_recommended = triggered && indicator.direction == IndicatorDirection::Refutes;
    IndicatorEvaluation {
        indicator_id: indicator.id,
        assumption_id: indicator.assumption_id,
        title: indicator.title.clone(),
        severity: indicator.severity,
        direction: indicator.direction,
        triggered,
        matched_record_ids: matched.record_ids,
        matched_provenances: matched.provenances,
        evidence_summary: matched.summary,
        review_recommended,
    }
}

struct RuleMatch {
    triggered: bool,
    record_ids: Vec<String>,
    provenances: Vec<Provenance>,
    summary: String,
}

fn match_rule(rule: &IndicatorRule, data: &InvestigationData) -> RuleMatch {
    match rule {
        IndicatorRule::EntityKindCountAtLeast {
            entity_kind,
            min_count,
        } => match_entity_kind_count(data, entity_kind, *min_count),
        IndicatorRule::AssertionPredicateContains {
            predicate,
            value_substring,
        } => match_assertion_predicate(data, predicate, value_substring),
        IndicatorRule::EntityLabelMatches { substring } => match_entity_label(data, substring),
        IndicatorRule::FindingTagPresent { tag } => match_finding_tag(data, tag),
        IndicatorRule::ProvenanceCountAtLeast {
            provenance,
            min_count,
        } => match_provenance_count(data, *provenance, *min_count),
    }
}

fn match_entity_kind_count(
    data: &InvestigationData,
    entity_kind: &str,
    min_count: u32,
) -> RuleMatch {
    let wanted = EntityKind::parse(entity_kind);
    let mut ids = Vec::new();
    let mut provenances = BTreeSet::new();
    for entity in &data.entities {
        if entity.kind == wanted
            || entity
                .kind
                .as_str()
                .eq_ignore_ascii_case(entity_kind.trim())
        {
            ids.push(entity.id.to_string());
            provenances.insert(entity.provenance);
        }
    }
    ids.sort();
    let count = ids.len() as u32;
    let triggered = count >= min_count;
    RuleMatch {
        triggered,
        record_ids: ids,
        provenances: provenances.into_iter().collect(),
        summary: format!(
            "{count} visible entit{} of kind {entity_kind} (need {min_count})",
            if count == 1 { "y" } else { "ies" }
        ),
    }
}

fn match_assertion_predicate(
    data: &InvestigationData,
    predicate: &str,
    value_substring: &str,
) -> RuleMatch {
    let predicate_key = predicate.trim();
    let needle = value_substring.trim().to_ascii_lowercase();
    let mut ids = Vec::new();
    let mut provenances = BTreeSet::new();
    for assertion in &data.property_assertions {
        if !assertion.is_active() {
            continue;
        }
        if assertion.key.eq_ignore_ascii_case(predicate_key)
            && assertion.value.to_ascii_lowercase().contains(&needle)
        {
            ids.push(assertion.id.to_string());
            provenances.insert(assertion.provenance);
        }
    }
    for entity in &data.entities {
        let field_hit = entity.fields.0.iter().any(|(key, value)| {
            key.eq_ignore_ascii_case(predicate_key) && value.to_ascii_lowercase().contains(&needle)
        });
        if field_hit {
            ids.push(entity.id.to_string());
            provenances.insert(entity.provenance);
        }
    }
    ids.sort();
    ids.dedup();
    let triggered = !ids.is_empty();
    RuleMatch {
        triggered,
        record_ids: ids,
        provenances: provenances.into_iter().collect(),
        summary: if triggered {
            format!("predicate {predicate_key} contains {value_substring:?}")
        } else {
            format!("no visible assertion {predicate_key} contains {value_substring:?}")
        },
    }
}

fn match_entity_label(data: &InvestigationData, substring: &str) -> RuleMatch {
    let needle = substring.trim().to_ascii_lowercase();
    let mut ids = Vec::new();
    let mut provenances = BTreeSet::new();
    for entity in &data.entities {
        let haystack = format!(
            "{} {} {}",
            entity.label,
            entity.value,
            entity.display_name()
        )
        .to_ascii_lowercase();
        if haystack.contains(&needle) {
            ids.push(entity.id.to_string());
            provenances.insert(entity.provenance);
        }
    }
    ids.sort();
    let triggered = !ids.is_empty();
    RuleMatch {
        triggered,
        record_ids: ids,
        provenances: provenances.into_iter().collect(),
        summary: if triggered {
            format!("entity label/value matches {substring:?}")
        } else {
            format!("no visible entity label/value matches {substring:?}")
        },
    }
}

fn match_finding_tag(data: &InvestigationData, tag: &str) -> RuleMatch {
    let needle = tag.trim().to_ascii_lowercase();
    let mut ids = Vec::new();
    let mut provenances = BTreeSet::new();
    for finding in &data.findings {
        if finding_has_tag(finding.title.as_str(), finding.details.as_str(), &needle) {
            ids.push(finding.id.to_string());
            provenances.insert(finding.provenance);
        }
    }
    ids.sort();
    let triggered = !ids.is_empty();
    RuleMatch {
        triggered,
        record_ids: ids,
        provenances: provenances.into_iter().collect(),
        summary: if triggered {
            format!("finding tag {tag:?} is present")
        } else {
            format!("finding tag {tag:?} is absent")
        },
    }
}

fn finding_has_tag(title: &str, details: &str, needle: &str) -> bool {
    let haystack = format!("{title} {details}").to_ascii_lowercase();
    haystack.contains(needle)
}

fn match_provenance_count(
    data: &InvestigationData,
    provenance: Provenance,
    min_count: u32,
) -> RuleMatch {
    let mut ids = Vec::new();
    for entity in &data.entities {
        if entity.provenance == provenance {
            ids.push(entity.id.to_string());
        }
    }
    for finding in &data.findings {
        if finding.provenance == provenance {
            ids.push(finding.id.to_string());
        }
    }
    for source in &data.sources {
        if source.provenance == provenance {
            ids.push(source.id.to_string());
        }
    }
    for assertion in &data.property_assertions {
        if assertion.is_active() && assertion.provenance == provenance {
            ids.push(assertion.id.to_string());
        }
    }
    ids.sort();
    ids.dedup();
    let count = ids.len() as u32;
    let triggered = count >= min_count;
    RuleMatch {
        triggered,
        record_ids: ids,
        provenances: if triggered {
            vec![provenance]
        } else {
            Vec::new()
        },
        summary: format!(
            "{count} visible {} record(s) (need {min_count})",
            provenance.as_str()
        ),
    }
}

fn summarize_tradecraft(
    assumptions: &[KeyAssumption],
    evaluations: &[IndicatorEvaluation],
) -> TradecraftSummary {
    let total_assumptions = assumptions.len();
    let broken_or_fragile_count = assumptions
        .iter()
        .filter(|assumption| assumption.status.is_broken_or_fragile())
        .count();
    let critical_unverified_count = assumptions
        .iter()
        .filter(|assumption| {
            assumption.sensitivity == AssumptionSensitivity::Critical
                && assumption.status == AssumptionStatus::Unverified
        })
        .count();
    let triggered_warnings_count = evaluations
        .iter()
        .filter(|evaluation| evaluation.triggered)
        .count();
    let refuting_triggers_count = evaluations
        .iter()
        .filter(|evaluation| {
            evaluation.triggered && evaluation.direction == IndicatorDirection::Refutes
        })
        .count();
    TradecraftSummary {
        total_assumptions,
        broken_or_fragile_count,
        critical_unverified_count,
        triggered_warnings_count,
        refuting_triggers_count,
    }
}

fn validate_min_count(min_count: u32) -> Result<(), TradecraftError> {
    if min_count < 1 {
        return Err(TradecraftError::new("min_count must be >= 1"));
    }
    Ok(())
}

fn validate_rule_token(value: &str, label: &str) -> Result<(), TradecraftError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(TradecraftError::new(format!("{label} must not be empty")));
    }
    if trimmed.chars().count() > MAX_INDICATOR_RULE_CHARS {
        return Err(TradecraftError::new(format!(
            "{label} must be at most {MAX_INDICATOR_RULE_CHARS} characters"
        )));
    }
    Ok(())
}

fn validate_required_text(
    value: &str,
    label: &str,
    max_chars: usize,
) -> Result<String, TradecraftError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(TradecraftError::new(format!("{label} must not be empty")));
    }
    if trimmed.chars().count() > max_chars {
        return Err(TradecraftError::new(format!(
            "{label} must be at most {max_chars} characters"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_optional_text(
    value: &str,
    label: &str,
    max_chars: usize,
) -> Result<String, TradecraftError> {
    let trimmed = value.trim();
    if trimmed.chars().count() > max_chars {
        return Err(TradecraftError::new(format!(
            "{label} must be at most {max_chars} characters"
        )));
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::common::now;
    use crate::model::entity::Entity;
    use crate::model::finding::Finding;
    use crate::model::workspace::InvestigationData;
    use crate::model::{Confidence, Fields};

    fn sample_investigation(marking: Marking) -> Investigation {
        let stamp = now();
        Investigation {
            id: Uuid::from_u128(1),
            name: "KAC Case".into(),
            description: String::new(),
            tags: Vec::new(),
            marking,
            created_at: stamp,
            updated_at: stamp,
        }
    }

    fn sample_entity(
        id: u128,
        kind: EntityKind,
        value: &str,
        label: &str,
        marking: Marking,
    ) -> Entity {
        let stamp = now();
        let mut fields = Fields::new();
        if marking != Marking::Unmarked {
            fields.set("marking", marking.as_str());
        }
        Entity {
            id: Uuid::from_u128(id),
            investigation_id: Uuid::from_u128(1),
            seq: id as i64,
            kind,
            value: value.into(),
            label: label.into(),
            notes: String::new(),
            provenance: Provenance::Collected,
            fields,
            source_ids: Vec::new(),
            created_at: stamp,
            updated_at: stamp,
        }
    }

    fn sample_finding(id: u128, title: &str, details: &str, marking: Marking) -> Finding {
        let stamp = now();
        Finding {
            id: Uuid::from_u128(id),
            investigation_id: Uuid::from_u128(1),
            seq: id as i64,
            page_id: None,
            title: title.into(),
            details: details.into(),
            confidence: Confidence::Medium,
            provenance: Provenance::Analyst,
            source_ids: Vec::new(),
            marking,
            admiralty: None,
            created_at: stamp,
            updated_at: stamp,
        }
    }

    fn sample_assumption(
        status: AssumptionStatus,
        sensitivity: AssumptionSensitivity,
    ) -> KeyAssumption {
        let stamp = now();
        KeyAssumption {
            id: Uuid::from_u128(10),
            investigation_id: Uuid::from_u128(1),
            statement: "The host is attacker-controlled".into(),
            rationale: "shared infra".into(),
            sensitivity,
            confidence: 40,
            status,
            marking: Marking::Unmarked,
            provenance: Provenance::Analyst,
            linked_finding_ids: Vec::new(),
            linked_entity_ids: Vec::new(),
            created_at: stamp,
            updated_at: stamp,
        }
    }

    fn sample_indicator(
        id: u128,
        direction: IndicatorDirection,
        rule: IndicatorRule,
        marking: Marking,
        title: &str,
    ) -> WarningIndicator {
        let stamp = now();
        WarningIndicator {
            id: Uuid::from_u128(id),
            investigation_id: Uuid::from_u128(1),
            assumption_id: Some(Uuid::from_u128(10)),
            title: title.into(),
            description: String::new(),
            severity: IndicatorSeverity::Warning,
            direction,
            rule,
            marking,
            provenance: Provenance::Analyst,
            created_at: stamp,
            updated_at: stamp,
        }
    }

    fn empty_data(investigation: Investigation) -> InvestigationData {
        InvestigationData::empty(investigation)
    }

    #[test]
    fn confidence_above_100_is_rejected() {
        let error = parse_assumption_confidence(101).expect_err("reject");
        assert!(error.message.contains("0 and 100"));
        assert!(validate_assumption_confidence(100).is_ok());
    }

    #[test]
    fn rule_json_rejects_active_or_unknown_matchers() {
        let error =
            parse_indicator_rule_json(r#"{"type":"shell","command":"id"}"#).expect_err("shell");
        assert!(error.message.contains("invalid indicator rule JSON"));
        let parsed = parse_indicator_rule_json(
            r#"{"type":"entity_kind_count_at_least","entity_kind":"domain","min_count":1}"#,
        )
        .expect("passive");
        assert_eq!(parsed.kind_key(), "entity_kind_count_at_least");
    }

    #[test]
    fn confirming_and_refuting_rules_evaluate_passively() {
        let investigation = sample_investigation(Marking::Unmarked);
        let mut data = empty_data(investigation);
        data.entities.push(sample_entity(
            2,
            EntityKind::Domain,
            "example.com",
            "Example",
            Marking::Unmarked,
        ));
        data.findings.push(sample_finding(
            3,
            "C2 beacon",
            "tag:exfil observed",
            Marking::Unmarked,
        ));
        let assumptions = vec![sample_assumption(
            AssumptionStatus::Unverified,
            AssumptionSensitivity::Critical,
        )];
        let indicators = vec![
            sample_indicator(
                20,
                IndicatorDirection::Confirms,
                IndicatorRule::EntityKindCountAtLeast {
                    entity_kind: "domain".into(),
                    min_count: 1,
                },
                Marking::Unmarked,
                "Domain present",
            ),
            sample_indicator(
                21,
                IndicatorDirection::Refutes,
                IndicatorRule::FindingTagPresent {
                    tag: "exfil".into(),
                },
                Marking::Unmarked,
                "Exfil tag",
            ),
        ];
        let report = evaluate_indicators(&data, &assumptions, &indicators, None);
        assert!(!report.withheld);
        assert_eq!(report.summary.total_assumptions, 1);
        assert_eq!(report.summary.critical_unverified_count, 1);
        assert_eq!(report.summary.triggered_warnings_count, 2);
        assert_eq!(report.summary.refuting_triggers_count, 1);
        assert!(report.review_recommended);
        assert_eq!(assumptions[0].status, AssumptionStatus::Unverified);
        let confirm = report
            .evaluations
            .iter()
            .find(|evaluation| evaluation.indicator_id == Uuid::from_u128(20))
            .expect("confirm");
        assert!(confirm.triggered);
        assert!(!confirm.review_recommended);
        let refute = report
            .evaluations
            .iter()
            .find(|evaluation| evaluation.indicator_id == Uuid::from_u128(21))
            .expect("refute");
        assert!(refute.triggered);
        assert!(refute.review_recommended);
    }

    #[test]
    fn tlp_ceiling_redacts_before_evaluation_and_does_not_leak() {
        let investigation = sample_investigation(Marking::TlpGreen);
        let mut data = empty_data(investigation);
        data.entities.push(sample_entity(
            2,
            EntityKind::Domain,
            "classified-host.example",
            "classified-label",
            Marking::TlpRed,
        ));
        data.findings.push(sample_finding(
            3,
            "classified-finding-title",
            "secret-exfil-tag",
            Marking::TlpRed,
        ));
        let mut assumption =
            sample_assumption(AssumptionStatus::Fragile, AssumptionSensitivity::High);
        assumption.marking = Marking::TlpRed;
        assumption.statement = "classified-assumption".into();
        let indicators = vec![
            sample_indicator(
                20,
                IndicatorDirection::Confirms,
                IndicatorRule::EntityLabelMatches {
                    substring: "classified-label".into(),
                },
                Marking::TlpRed,
                "classified-indicator-title",
            ),
            sample_indicator(
                21,
                IndicatorDirection::Refutes,
                IndicatorRule::FindingTagPresent {
                    tag: "secret-exfil-tag".into(),
                },
                Marking::Unmarked,
                "Visible refute",
            ),
        ];
        let report =
            evaluate_indicators(&data, &[assumption], &indicators, Some(Marking::TlpGreen));
        let json = tradecraft_json_for_leak_check(&report);
        // Visible indicator rules may name the matcher they were written against.
        // Withheld case records, assumption statements, and indicator titles must not.
        for leak in [
            "classified-host.example",
            "classified-label",
            "classified-finding-title",
            "classified-assumption",
            "classified-indicator-title",
        ] {
            assert!(!json.contains(leak), "leaked {leak}: {json}");
        }
        assert_eq!(report.summary.triggered_warnings_count, 0);
        assert!(
            report
                .evaluations
                .iter()
                .all(|evaluation| evaluation.matched_record_ids.is_empty())
        );
        let classified_entity_id = Uuid::from_u128(2).to_string();
        let classified_finding_id = Uuid::from_u128(3).to_string();
        assert!(report.evaluations.iter().all(|evaluation| {
            !evaluation
                .matched_record_ids
                .contains(&classified_entity_id)
                && !evaluation
                    .matched_record_ids
                    .contains(&classified_finding_id)
        }));
    }

    #[test]
    fn evaluation_order_is_deterministic() {
        let investigation = sample_investigation(Marking::Unmarked);
        let data = empty_data(investigation);
        let indicators = vec![
            sample_indicator(
                30,
                IndicatorDirection::Confirms,
                IndicatorRule::EntityKindCountAtLeast {
                    entity_kind: "ip".into(),
                    min_count: 1,
                },
                Marking::Unmarked,
                "later",
            ),
            sample_indicator(
                22,
                IndicatorDirection::Confirms,
                IndicatorRule::EntityKindCountAtLeast {
                    entity_kind: "ip".into(),
                    min_count: 1,
                },
                Marking::Unmarked,
                "earlier",
            ),
        ];
        let report = evaluate_indicators(&data, &[], &indicators, None);
        let ids: Vec<Uuid> = report
            .evaluations
            .iter()
            .map(|evaluation| evaluation.indicator_id)
            .collect();
        assert_eq!(ids, vec![Uuid::from_u128(22), Uuid::from_u128(30)]);
    }
}
