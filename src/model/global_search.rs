//! Unified cross-case search studio: typed query, TLP-safe ranking, and snippets.
//!
//! Callers load [`InvestigationData`] snapshots and apply [`redact_investigation`]
//! **before** this module builds titles, subtitles, or snippets. Records that
//! disappear under the ceiling only increment [`GlobalSearchResponse::redacted_count`].
//! Provenance badges (`COL` / `EXT` / `ANL` / `AI`) are copied from the stored
//! [`Provenance`] and never rewritten.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::admiralty::AdmiraltyRating;
use super::artifact::Artifact;
use super::common::{Confidence, Provenance, Timestamp};
use super::entity::Entity;
use super::finding::Finding;
use super::fts::tokenize_user_query;
use super::marking::Marking;
use super::note::Note;
use super::redaction::{effective_marking, marking_from_fields, redact_investigation};
use super::source::Source;
use super::workspace::InvestigationData;

/// Default hit budget when `limit` is omitted.
pub const DEFAULT_GLOBAL_SEARCH_STUDIO_LIMIT: u32 = 50;
/// Inclusive upper bound for `limit`.
pub const MAX_GLOBAL_SEARCH_STUDIO_LIMIT: u32 = 200;
/// Inclusive lower bound for `limit`.
pub const MIN_GLOBAL_SEARCH_STUDIO_LIMIT: u32 = 1;
/// Maximum accepted query length.
pub const MAX_GLOBAL_SEARCH_QUERY_LEN: usize = 200;
/// Snippet window in characters.
pub const GLOBAL_SEARCH_SNIPPET_CHARS: usize = 160;

const TITLE_EXACT_BOOST: i64 = 80;
const TITLE_TOKEN_BOOST: i64 = 40;
const SUBTITLE_TOKEN_BOOST: i64 = 20;
const BODY_TOKEN_BOOST: i64 = 10;
const ALL_TOKENS_BOOST: i64 = 25;

/// Record kinds covered by the Unified Cross-Case Search Studio.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GlobalSearchKind {
    Entity,
    Finding,
    Source,
    Note,
    Artifact,
}

impl GlobalSearchKind {
    pub const ALL: [GlobalSearchKind; 5] = [
        GlobalSearchKind::Entity,
        GlobalSearchKind::Finding,
        GlobalSearchKind::Source,
        GlobalSearchKind::Note,
        GlobalSearchKind::Artifact,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Entity => "entity",
            Self::Finding => "finding",
            Self::Source => "source",
            Self::Note => "note",
            Self::Artifact => "artifact",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "entity" | "entities" => Some(Self::Entity),
            "finding" | "findings" => Some(Self::Finding),
            "source" | "sources" => Some(Self::Source),
            "note" | "notes" => Some(Self::Note),
            "artifact" | "artifacts" => Some(Self::Artifact),
            _ => None,
        }
    }

    fn rank_boost(self) -> i64 {
        match self {
            Self::Entity => 5,
            Self::Finding => 4,
            Self::Source => 3,
            Self::Note => 2,
            Self::Artifact => 1,
        }
    }

    fn deep_link_studio(self) -> &'static str {
        match self {
            Self::Entity => "dossier360",
            Self::Finding => "ontology",
            Self::Source | Self::Artifact => "evidenceVault",
            Self::Note => "workspace",
        }
    }
}

impl fmt::Display for GlobalSearchKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for GlobalSearchKind {
    type Err = GlobalSearchError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value).ok_or_else(|| {
            GlobalSearchError::bad_request(format!(
                "unknown search kind {value:?}; use entity, finding, source, note, or artifact"
            ))
        })
    }
}

/// Unvalidated studio query assembled from HTTP, CLI, or tests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GlobalSearchRequest {
    pub query: String,
    pub case_ids: Option<String>,
    pub kinds: Option<String>,
    pub provenance: Option<String>,
    pub max_tlp: Option<String>,
    pub min_confidence: Option<String>,
    pub min_admiralty: Option<String>,
    pub limit: Option<u32>,
}

/// Validated, strongly typed studio query.
#[derive(Clone, Debug, PartialEq)]
pub struct GlobalSearchQuery {
    pub query: String,
    pub case_ids: Option<Vec<Uuid>>,
    pub kinds: Option<Vec<GlobalSearchKind>>,
    pub provenance: Option<Vec<String>>,
    pub max_tlp: Option<Marking>,
    pub min_confidence: Option<Confidence>,
    pub min_admiralty: Option<AdmiraltyRating>,
    pub limit: u32,
}

/// One ranked, TLP-visible hit.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GlobalSearchHit {
    pub case_id: Uuid,
    pub case_title: String,
    pub kind: GlobalSearchKind,
    pub record_id: Uuid,
    pub title: String,
    pub subtitle: String,
    pub snippet: String,
    pub matched_terms: Vec<String>,
    pub provenance: String,
    pub tlp: Marking,
    pub admiralty: Option<String>,
    pub score: i64,
    pub updated_at: Timestamp,
    pub deep_link_studio: String,
}

/// Studio response: ranked hits plus facet counts. Redacted rows never appear here.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GlobalSearchResponse {
    pub query: GlobalSearchQueryView,
    pub total_hits: usize,
    pub truncated: bool,
    pub by_kind_counts: BTreeMap<String, usize>,
    pub by_case_counts: BTreeMap<String, usize>,
    pub redacted_count: usize,
    pub hits: Vec<GlobalSearchHit>,
}

/// Echo of the validated query in JSON-friendly form.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GlobalSearchQueryView {
    pub query: String,
    pub case_ids: Option<Vec<Uuid>>,
    pub kinds: Option<Vec<GlobalSearchKind>>,
    pub provenance: Option<Vec<String>>,
    pub max_tlp: Option<Marking>,
    pub min_confidence: Option<Confidence>,
    pub min_admiralty: Option<String>,
    pub limit: u32,
}

/// Studio query / validation error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GlobalSearchError {
    BadRequest(String),
}

impl GlobalSearchError {
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::BadRequest(message.into())
    }
}

impl fmt::Display for GlobalSearchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadRequest(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for GlobalSearchError {}

/// One loaded case plus the TLP-visible snapshot used for matching and snippets.
#[derive(Clone, Debug)]
pub struct GlobalSearchCaseInput {
    pub original: InvestigationData,
    pub visible: Option<InvestigationData>,
}

/// Validates untrusted studio parameters. Never panics.
pub fn validate_global_search_query(
    request: &GlobalSearchRequest,
) -> Result<GlobalSearchQuery, GlobalSearchError> {
    let query = request.query.trim().to_string();
    if query.chars().count() > MAX_GLOBAL_SEARCH_QUERY_LEN {
        return Err(GlobalSearchError::bad_request(format!(
            "query must be at most {MAX_GLOBAL_SEARCH_QUERY_LEN} characters"
        )));
    }
    let case_ids = parse_case_ids(request.case_ids.as_deref())?;
    let kinds = parse_kinds(request.kinds.as_deref())?;
    let provenance = parse_provenance_badges(request.provenance.as_deref())?;
    let max_tlp = parse_optional_marking(request.max_tlp.as_deref())?;
    let min_confidence = parse_optional_confidence(request.min_confidence.as_deref())?;
    let min_admiralty = parse_optional_admiralty(request.min_admiralty.as_deref())?;
    let limit = resolve_limit(request.limit)?;
    Ok(GlobalSearchQuery {
        query,
        case_ids,
        kinds,
        provenance,
        max_tlp,
        min_confidence,
        min_admiralty,
        limit,
    })
}

/// Runs TLP-safe ranked search over already-loaded cases.
///
/// `visible` is `None` when the investigation marking exceeds `max_tlp`. Matching
/// then counts withheld rows and never copies their text into hits.
pub fn run_global_search(
    cases: &[GlobalSearchCaseInput],
    query: &GlobalSearchQuery,
) -> GlobalSearchResponse {
    run_global_search_with_ranks(cases, query, &HashMap::new())
}

/// Same as [`run_global_search`], with optional FTS5 / artifact rank boosts.
pub fn run_global_search_with_ranks(
    cases: &[GlobalSearchCaseInput],
    query: &GlobalSearchQuery,
    ranks: &HashMap<(Uuid, GlobalSearchKind, Uuid), i64>,
) -> GlobalSearchResponse {
    let tokens = tokenize_user_query(&query.query);
    let mut hits = Vec::new();
    let mut redacted_count = 0usize;
    if tokens.is_empty() {
        return empty_response(query, 0);
    }
    let mut facet_query = query.clone();
    facet_query.kinds = None;
    let mut facet_hits = Vec::new();
    for case in cases {
        if !case_in_scope(case, query) {
            continue;
        }
        let original_matches = collect_matches(&case.original, query, &tokens, true);
        match &case.visible {
            None => {
                redacted_count = redacted_count.saturating_add(original_matches.len());
            }
            Some(visible) => {
                let mut visible_facet_matches =
                    collect_matches(visible, &facet_query, &tokens, true);
                drop_above_ceiling_hits(&mut visible_facet_matches, query);
                let visible_ids: HashSet<(GlobalSearchKind, Uuid)> = visible_facet_matches
                    .iter()
                    .map(|hit| (hit.kind, hit.record_id))
                    .collect();
                for candidate in &original_matches {
                    if !visible_ids.contains(&(candidate.kind, candidate.record_id))
                        && kind_allowed(query, candidate.kind)
                    {
                        redacted_count = redacted_count.saturating_add(1);
                    }
                }
                let visible_matches = visible_facet_matches
                    .iter()
                    .filter(|hit| kind_allowed(query, hit.kind))
                    .cloned()
                    .collect::<Vec<_>>();
                facet_hits.extend(visible_facet_matches);
                hits.extend(visible_matches);
            }
        }
    }
    apply_rank_boosts_to_hits(&mut hits, ranks);
    apply_rank_boosts_to_hits(&mut facet_hits, ranks);
    sort_hits(&mut hits);
    let total_hits = hits.len();
    let by_kind_counts = count_by_kind(&facet_hits);
    let by_case_counts = count_by_case(&hits);
    let truncated = total_hits > query.limit as usize;
    hits.truncate(query.limit as usize);
    GlobalSearchResponse {
        query: query_view(query),
        total_hits,
        truncated,
        by_kind_counts,
        by_case_counts,
        redacted_count,
        hits,
    }
}

/// Applies the marking ceiling to one loaded case. Hidden cases return `None`.
pub fn visible_case_for_search(
    data: &InvestigationData,
    ceiling: Option<Marking>,
) -> Option<InvestigationData> {
    let Some(ceiling) = ceiling else {
        return Some(data.clone());
    };
    if data.investigation.marking.exceeds(ceiling) {
        return None;
    }
    Some(redact_investigation(data, ceiling).0)
}

/// JSON used by leak checks: serialized hits plus facet maps, never withheld text.
///
/// The echoed query is the caller's own input and is omitted so a search for a
/// withheld token cannot be mistaken for a snippet leak.
pub fn global_search_json_for_leak_check(response: &GlobalSearchResponse) -> String {
    serde_json::json!({
        "total_hits": response.total_hits,
        "truncated": response.truncated,
        "by_kind_counts": response.by_kind_counts,
        "by_case_counts": response.by_case_counts,
        "redacted_count": response.redacted_count,
        "hits": response.hits,
    })
    .to_string()
}

fn empty_response(query: &GlobalSearchQuery, redacted_count: usize) -> GlobalSearchResponse {
    GlobalSearchResponse {
        query: query_view(query),
        total_hits: 0,
        truncated: false,
        by_kind_counts: BTreeMap::new(),
        by_case_counts: BTreeMap::new(),
        redacted_count,
        hits: Vec::new(),
    }
}

fn query_view(query: &GlobalSearchQuery) -> GlobalSearchQueryView {
    GlobalSearchQueryView {
        query: query.query.clone(),
        case_ids: query.case_ids.clone(),
        kinds: query.kinds.clone(),
        provenance: query.provenance.clone(),
        max_tlp: query.max_tlp,
        min_confidence: query.min_confidence,
        min_admiralty: query
            .min_admiralty
            .map(|rating| rating.as_str().to_string()),
        limit: query.limit,
    }
}

fn case_in_scope(case: &GlobalSearchCaseInput, query: &GlobalSearchQuery) -> bool {
    match &query.case_ids {
        Some(ids) => ids.contains(&case.original.investigation.id),
        None => true,
    }
}

fn collect_matches(
    data: &InvestigationData,
    query: &GlobalSearchQuery,
    tokens: &[String],
    apply_record_filters: bool,
) -> Vec<GlobalSearchHit> {
    let mut hits = Vec::new();
    if kind_allowed(query, GlobalSearchKind::Entity) {
        for entity in &data.entities {
            if let Some(hit) = match_entity(data, entity, tokens, query, apply_record_filters) {
                hits.push(hit);
            }
        }
    }
    if kind_allowed(query, GlobalSearchKind::Finding) {
        for finding in &data.findings {
            if let Some(hit) = match_finding(data, finding, tokens, query, apply_record_filters) {
                hits.push(hit);
            }
        }
    }
    if kind_allowed(query, GlobalSearchKind::Source) {
        for source in &data.sources {
            if let Some(hit) = match_source(data, source, tokens, query, apply_record_filters) {
                hits.push(hit);
            }
        }
    }
    if kind_allowed(query, GlobalSearchKind::Note) {
        for note in &data.notes {
            if let Some(hit) = match_note(data, note, tokens, query, apply_record_filters) {
                hits.push(hit);
            }
        }
    }
    if kind_allowed(query, GlobalSearchKind::Artifact) {
        for artifact in &data.artifacts {
            if let Some(hit) = match_artifact(data, artifact, tokens, query, apply_record_filters) {
                hits.push(hit);
            }
        }
    }
    hits
}

fn kind_allowed(query: &GlobalSearchQuery, kind: GlobalSearchKind) -> bool {
    match &query.kinds {
        Some(kinds) => kinds.contains(&kind),
        None => true,
    }
}

fn match_entity(
    data: &InvestigationData,
    entity: &Entity,
    tokens: &[String],
    query: &GlobalSearchQuery,
    apply_record_filters: bool,
) -> Option<GlobalSearchHit> {
    let title = entity.display_name().to_string();
    let subtitle = format!("{} · {}", entity.kind.as_str(), entity.value);
    let body = format!(
        "{} {} {} {}",
        entity.label,
        entity.value,
        entity.notes,
        fields_text(&entity.fields)
    );
    let tlp = effective_marking(data.investigation.marking, entity.marking());
    build_hit(
        data,
        GlobalSearchKind::Entity,
        entity.id,
        title,
        subtitle,
        body,
        provenance_badge(entity.provenance),
        tlp,
        None,
        None,
        entity.updated_at,
        tokens,
        query,
        apply_record_filters,
    )
}

fn match_finding(
    data: &InvestigationData,
    finding: &Finding,
    tokens: &[String],
    query: &GlobalSearchQuery,
    apply_record_filters: bool,
) -> Option<GlobalSearchHit> {
    let tlp = effective_marking(data.investigation.marking, finding.marking);
    build_hit(
        data,
        GlobalSearchKind::Finding,
        finding.id,
        finding.title.clone(),
        finding.confidence.as_str().to_string(),
        format!("{} {}", finding.title, finding.details),
        provenance_badge(finding.provenance),
        tlp,
        Some(finding.confidence),
        finding.admiralty,
        finding.updated_at,
        tokens,
        query,
        apply_record_filters,
    )
}

fn match_source(
    data: &InvestigationData,
    source: &Source,
    tokens: &[String],
    query: &GlobalSearchQuery,
    apply_record_filters: bool,
) -> Option<GlobalSearchHit> {
    let tlp = effective_marking(
        data.investigation.marking,
        marking_from_fields(&source.fields),
    );
    let url = source.url.clone().unwrap_or_default();
    build_hit(
        data,
        GlobalSearchKind::Source,
        source.id,
        source.title.clone(),
        source.kind.as_str().to_string(),
        format!(
            "{} {} {} {} {}",
            source.title,
            url,
            source.content,
            source.notes,
            fields_text(&source.fields)
        ),
        provenance_badge(source.provenance),
        tlp,
        None,
        source.admiralty,
        source.last_seen_at.unwrap_or(source.retrieved_at),
        tokens,
        query,
        apply_record_filters,
    )
}

fn match_note(
    data: &InvestigationData,
    note: &Note,
    tokens: &[String],
    query: &GlobalSearchQuery,
    apply_record_filters: bool,
) -> Option<GlobalSearchHit> {
    let tlp = effective_marking(data.investigation.marking, note.marking);
    build_hit(
        data,
        GlobalSearchKind::Note,
        note.id,
        note_headline(&note.body),
        "analyst note".to_string(),
        note.body.clone(),
        provenance_badge(note.provenance),
        tlp,
        None,
        None,
        note.updated_at,
        tokens,
        query,
        apply_record_filters,
    )
}

fn match_artifact(
    data: &InvestigationData,
    artifact: &Artifact,
    tokens: &[String],
    query: &GlobalSearchQuery,
    apply_record_filters: bool,
) -> Option<GlobalSearchHit> {
    let tlp = effective_marking(
        data.investigation.marking,
        marking_from_fields(&artifact.fields),
    );
    let provenance = artifact_provenance(data, artifact);
    let sha = artifact.sha256.clone().unwrap_or_default();
    let mime = artifact.mime.clone().unwrap_or_default();
    build_hit(
        data,
        GlobalSearchKind::Artifact,
        artifact.id,
        artifact.name.clone(),
        artifact.kind.as_str().to_string(),
        format!("{} {} {} {}", artifact.name, artifact.path, mime, sha),
        provenance,
        tlp,
        None,
        None,
        artifact.created_at,
        tokens,
        query,
        apply_record_filters,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_hit(
    data: &InvestigationData,
    kind: GlobalSearchKind,
    record_id: Uuid,
    title: String,
    subtitle: String,
    body: String,
    provenance: String,
    tlp: Marking,
    confidence: Option<Confidence>,
    admiralty: Option<AdmiraltyRating>,
    updated_at: Timestamp,
    tokens: &[String],
    query: &GlobalSearchQuery,
    apply_record_filters: bool,
) -> Option<GlobalSearchHit> {
    if apply_record_filters {
        if !provenance_allowed(query, &provenance) {
            return None;
        }
        if !confidence_allowed(query, confidence) {
            return None;
        }
        if !admiralty_allowed(query, admiralty) {
            return None;
        }
    }
    let matched_terms = matched_terms(tokens, &title, &subtitle, &body);
    if matched_terms.is_empty() {
        return None;
    }
    let score = score_hit(kind, &title, &subtitle, &body, tokens, &matched_terms);
    Some(GlobalSearchHit {
        case_id: data.investigation.id,
        case_title: data.investigation.name.clone(),
        kind,
        record_id,
        title,
        subtitle,
        snippet: build_snippet(&body, tokens),
        matched_terms,
        provenance,
        tlp,
        admiralty: admiralty.map(|rating| rating.as_str().to_string()),
        score,
        updated_at,
        deep_link_studio: kind.deep_link_studio().to_string(),
    })
}

fn provenance_badge(provenance: Provenance) -> String {
    provenance.badge().to_string()
}

fn artifact_provenance(data: &InvestigationData, artifact: &Artifact) -> String {
    artifact
        .source_id
        .and_then(|source_id| data.sources.iter().find(|source| source.id == source_id))
        .map(|source| provenance_badge(source.provenance))
        .unwrap_or_else(|| provenance_badge(Provenance::Collected))
}

fn provenance_allowed(query: &GlobalSearchQuery, badge: &str) -> bool {
    match &query.provenance {
        Some(allowed) => allowed.iter().any(|value| value == badge),
        None => true,
    }
}

fn confidence_allowed(query: &GlobalSearchQuery, confidence: Option<Confidence>) -> bool {
    let Some(minimum) = query.min_confidence else {
        return true;
    };
    match confidence {
        Some(value) => value >= minimum,
        None => true,
    }
}

fn admiralty_allowed(query: &GlobalSearchQuery, admiralty: Option<AdmiraltyRating>) -> bool {
    let Some(minimum) = query.min_admiralty else {
        return true;
    };
    match admiralty {
        Some(value) => admiralty_meets_floor(value, minimum),
        None => false,
    }
}

fn admiralty_meets_floor(value: AdmiraltyRating, minimum: AdmiraltyRating) -> bool {
    let (value_reliability, value_credibility) = value.strength();
    let (min_reliability, min_credibility) = minimum.strength();
    value_reliability > min_reliability
        || (value_reliability == min_reliability && value_credibility >= min_credibility)
}

fn matched_terms(tokens: &[String], title: &str, subtitle: &str, body: &str) -> Vec<String> {
    let haystack = format!("{title} {subtitle} {body}").to_ascii_lowercase();
    let mut matched = Vec::new();
    for token in tokens {
        let needle = token.to_ascii_lowercase();
        if haystack.contains(&needle) && !matched.iter().any(|seen| seen == token) {
            matched.push(token.clone());
        }
    }
    matched
}

fn score_hit(
    kind: GlobalSearchKind,
    title: &str,
    subtitle: &str,
    body: &str,
    tokens: &[String],
    matched: &[String],
) -> i64 {
    let title_lc = title.to_ascii_lowercase();
    let subtitle_lc = subtitle.to_ascii_lowercase();
    let body_lc = body.to_ascii_lowercase();
    let mut score = kind.rank_boost();
    if tokens.len() == matched.len() {
        score += ALL_TOKENS_BOOST;
    }
    let joined = tokens.join(" ").to_ascii_lowercase();
    if !joined.is_empty() && title_lc == joined {
        score += TITLE_EXACT_BOOST;
    }
    for token in tokens {
        let needle = token.to_ascii_lowercase();
        if title_lc.contains(&needle) {
            score += TITLE_TOKEN_BOOST;
        } else if subtitle_lc.contains(&needle) {
            score += SUBTITLE_TOKEN_BOOST;
        } else if body_lc.contains(&needle) {
            score += BODY_TOKEN_BOOST;
        }
    }
    score
}

fn build_snippet(body: &str, tokens: &[String]) -> String {
    let collapsed = collapse_whitespace(body);
    if collapsed.is_empty() {
        return String::new();
    }
    let lower = collapsed.to_ascii_lowercase();
    let mut start = 0usize;
    for token in tokens {
        let needle = token.to_ascii_lowercase();
        if let Some(index) = lower.find(&needle) {
            start = index.saturating_sub(24);
            break;
        }
    }
    let chars: Vec<char> = collapsed.chars().collect();
    let start = start.min(chars.len());
    let end = (start + GLOBAL_SEARCH_SNIPPET_CHARS).min(chars.len());
    let mut snippet: String = chars[start..end].iter().collect();
    if start > 0 {
        snippet = format!("…{snippet}");
    }
    if end < chars.len() {
        snippet.push('…');
    }
    snippet
}

fn collapse_whitespace(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn note_headline(body: &str) -> String {
    body.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("(empty note)")
        .to_string()
}

fn fields_text(fields: &super::common::Fields) -> String {
    fields
        .0
        .iter()
        .map(|(key, value)| format!("{key} {value}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn count_by_kind(hits: &[GlobalSearchHit]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for hit in hits {
        *counts.entry(hit.kind.as_str().to_string()).or_insert(0) += 1;
    }
    counts
}

fn count_by_case(hits: &[GlobalSearchHit]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for hit in hits {
        *counts.entry(hit.case_id.to_string()).or_insert(0) += 1;
    }
    counts
}

fn parse_case_ids(raw: Option<&str>) -> Result<Option<Vec<Uuid>>, GlobalSearchError> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let mut ids = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let id = Uuid::parse_str(trimmed)
            .map_err(|_| GlobalSearchError::bad_request(format!("invalid case id {trimmed:?}")))?;
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    if ids.is_empty() {
        return Ok(None);
    }
    Ok(Some(ids))
}

fn parse_kinds(raw: Option<&str>) -> Result<Option<Vec<GlobalSearchKind>>, GlobalSearchError> {
    parse_csv(raw, GlobalSearchKind::from_str)
}

fn parse_provenance_badges(raw: Option<&str>) -> Result<Option<Vec<String>>, GlobalSearchError> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let mut badges = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let badge = normalize_provenance_badge(trimmed)?;
        if !badges.iter().any(|seen| seen == &badge) {
            badges.push(badge);
        }
    }
    if badges.is_empty() {
        return Ok(None);
    }
    Ok(Some(badges))
}

fn normalize_provenance_badge(value: &str) -> Result<String, GlobalSearchError> {
    match value.trim().to_ascii_uppercase().as_str() {
        "COL" | "COLLECTED" => Ok("COL".to_string()),
        "EXT" | "EXTERNAL" => Ok("EXT".to_string()),
        "ANL" | "ANALYST" | "ANALYTICAL" => Ok("ANL".to_string()),
        "AI" | "AGENT" => Ok("AI".to_string()),
        _ => {
            if let Some(parsed) = Provenance::parse(value) {
                return Ok(parsed.badge().to_string());
            }
            Err(GlobalSearchError::bad_request(format!(
                "unknown provenance {value:?}; use COL, EXT, ANL, or AI"
            )))
        }
    }
}

fn parse_optional_marking(raw: Option<&str>) -> Result<Option<Marking>, GlobalSearchError> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    Marking::parse(raw)
        .map(Some)
        .map_err(|error| GlobalSearchError::bad_request(format!("invalid max_tlp: {error}")))
}

fn parse_optional_confidence(raw: Option<&str>) -> Result<Option<Confidence>, GlobalSearchError> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    Confidence::parse(raw).map(Some).ok_or_else(|| {
        GlobalSearchError::bad_request(format!(
            "unknown min_confidence {raw:?}; use unknown, low, medium, high, or confirmed"
        ))
    })
}

fn parse_optional_admiralty(
    raw: Option<&str>,
) -> Result<Option<AdmiraltyRating>, GlobalSearchError> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    AdmiraltyRating::parse(raw)
        .map(Some)
        .map_err(|error| GlobalSearchError::bad_request(format!("invalid min_admiralty: {error}")))
}

fn resolve_limit(limit: Option<u32>) -> Result<u32, GlobalSearchError> {
    match limit {
        None => Ok(DEFAULT_GLOBAL_SEARCH_STUDIO_LIMIT),
        Some(value)
            if (MIN_GLOBAL_SEARCH_STUDIO_LIMIT..=MAX_GLOBAL_SEARCH_STUDIO_LIMIT)
                .contains(&value) =>
        {
            Ok(value)
        }
        Some(_) => Err(GlobalSearchError::bad_request(format!(
            "limit must be between {MIN_GLOBAL_SEARCH_STUDIO_LIMIT} and {MAX_GLOBAL_SEARCH_STUDIO_LIMIT}"
        ))),
    }
}

fn parse_csv<T, F>(raw: Option<&str>, parse: F) -> Result<Option<Vec<T>>, GlobalSearchError>
where
    T: PartialEq,
    F: Fn(&str) -> Result<T, GlobalSearchError>,
{
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let mut values = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed = parse(trimmed)?;
        if !values.contains(&parsed) {
            values.push(parsed);
        }
    }
    if values.is_empty() {
        return Ok(None);
    }
    Ok(Some(values))
}

fn drop_above_ceiling_hits(hits: &mut Vec<GlobalSearchHit>, query: &GlobalSearchQuery) {
    let Some(ceiling) = query.max_tlp else {
        return;
    };
    hits.retain(|hit| !hit.tlp.exceeds(ceiling));
}

fn apply_rank_boosts_to_hits(
    hits: &mut [GlobalSearchHit],
    ranks: &HashMap<(Uuid, GlobalSearchKind, Uuid), i64>,
) {
    for hit in hits {
        if let Some(boost) = ranks.get(&(hit.case_id, hit.kind, hit.record_id)) {
            hit.score = hit.score.saturating_add(*boost);
        }
    }
}

fn sort_hits(hits: &mut [GlobalSearchHit]) {
    hits.sort_by_key(|hit| {
        (
            std::cmp::Reverse(hit.score),
            hit.case_title.to_ascii_lowercase(),
            hit.case_title.clone(),
            hit.kind,
            hit.record_id,
        )
    });
}

/// Converts a BM25 rank (more negative is better) into a positive score boost.
pub fn fts_rank_boost(rank: f64) -> i64 {
    if !rank.is_finite() {
        return 0;
    }
    let scaled = (-rank * 10.0).round();
    if scaled.is_nan() {
        return 0;
    }
    scaled.clamp(0.0, 1_000.0) as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ArtifactKind, EntityKind, Investigation, now};

    fn investigation(name: &str, marking: Marking) -> Investigation {
        Investigation {
            id: Uuid::new_v4(),
            name: name.to_string(),
            description: String::new(),
            tags: Vec::new(),
            marking,
            created_at: now(),
            updated_at: now(),
        }
    }

    fn empty_data(investigation: Investigation) -> InvestigationData {
        InvestigationData::empty(investigation)
    }

    fn entity(investigation_id: Uuid, value: &str, provenance: Provenance) -> Entity {
        Entity {
            id: Uuid::new_v4(),
            investigation_id,
            seq: 1,
            kind: EntityKind::Domain,
            value: value.to_string(),
            label: value.to_string(),
            notes: format!("notes for {value}"),
            provenance,
            fields: Default::default(),
            source_ids: Vec::new(),
            created_at: now(),
            updated_at: now(),
        }
    }

    fn query(text: &str) -> GlobalSearchQuery {
        validate_global_search_query(&GlobalSearchRequest {
            query: text.to_string(),
            limit: Some(50),
            ..GlobalSearchRequest::default()
        })
        .expect("query")
    }

    #[test]
    fn empty_query_returns_no_hits() {
        let investigation = investigation("Alpha", Marking::TlpGreen);
        let mut data = empty_data(investigation);
        data.entities.push(entity(
            data.investigation.id,
            "example.com",
            Provenance::Collected,
        ));
        let visible = visible_case_for_search(&data, None);
        let response = run_global_search(
            &[GlobalSearchCaseInput {
                original: data,
                visible,
            }],
            &query("   "),
        );
        assert_eq!(response.total_hits, 0);
        assert!(response.hits.is_empty());
    }

    #[test]
    fn ranks_title_matches_ahead_of_body_matches() {
        let investigation = investigation("Alpha", Marking::TlpGreen);
        let mut data = empty_data(investigation);
        let mut titled = entity(
            data.investigation.id,
            "pivot.example",
            Provenance::Collected,
        );
        titled.label = "pivot.example".into();
        let mut body_only = entity(data.investigation.id, "other.example", Provenance::Analyst);
        body_only.notes = "mentions pivot.example in notes".into();
        data.entities.push(body_only);
        data.entities.push(titled);
        let visible = visible_case_for_search(&data, None);
        let response = run_global_search(
            &[GlobalSearchCaseInput {
                original: data,
                visible,
            }],
            &query("pivot.example"),
        );
        assert_eq!(response.hits.len(), 2);
        assert_eq!(response.hits[0].title, "pivot.example");
        assert!(response.hits[0].score > response.hits[1].score);
    }

    #[test]
    fn tlp_ceiling_never_emits_redacted_text() {
        let mut investigation = investigation("Green Case", Marking::TlpGreen);
        investigation.marking = Marking::TlpGreen;
        let mut data = empty_data(investigation);
        let mut secret = entity(
            data.investigation.id,
            "secret-host.example",
            Provenance::Collected,
        );
        secret
            .fields
            .set(crate::model::OBJECT_MARKING_FIELD, "tlp:red");
        secret.notes = "classified-token-xyz".into();
        data.entities.push(secret);
        data.entities.push(entity(
            data.investigation.id,
            "visible-host.example",
            Provenance::Collected,
        ));
        let visible = visible_case_for_search(&data, Some(Marking::TlpGreen));
        let mut request = GlobalSearchRequest {
            query: "secret-host.example".into(),
            max_tlp: Some("TLP:GREEN".into()),
            limit: Some(25),
            ..GlobalSearchRequest::default()
        };
        let validated = validate_global_search_query(&request).expect("validated");
        let response = run_global_search(
            &[GlobalSearchCaseInput {
                original: data.clone(),
                visible: visible.clone(),
            }],
            &validated,
        );
        let encoded = global_search_json_for_leak_check(&response);
        assert!(!encoded.contains("secret-host.example"));
        assert!(!encoded.contains("classified-token-xyz"));
        assert!(response.redacted_count >= 1);
        request.query = "visible-host.example".into();
        let visible_query = validate_global_search_query(&request).expect("visible query");
        let visible_response = run_global_search(
            &[GlobalSearchCaseInput {
                original: data,
                visible,
            }],
            &visible_query,
        );
        assert_eq!(visible_response.hits.len(), 1);
        assert_eq!(visible_response.hits[0].title, "visible-host.example");
    }

    #[test]
    fn provenance_filter_keeps_badges_verbatim() {
        let investigation = investigation("Alpha", Marking::TlpGreen);
        let mut data = empty_data(investigation);
        data.entities.push(entity(
            data.investigation.id,
            "col.example",
            Provenance::Collected,
        ));
        data.entities.push(entity(
            data.investigation.id,
            "ai.example",
            Provenance::Agent,
        ));
        let visible = visible_case_for_search(&data, None);
        let validated = validate_global_search_query(&GlobalSearchRequest {
            query: "example".into(),
            provenance: Some("AI".into()),
            limit: Some(25),
            ..GlobalSearchRequest::default()
        })
        .expect("validated");
        let response = run_global_search(
            &[GlobalSearchCaseInput {
                original: data,
                visible,
            }],
            &validated,
        );
        assert_eq!(response.hits.len(), 1);
        assert_eq!(response.hits[0].provenance, "AI");
        assert_eq!(response.hits[0].title, "ai.example");
    }

    #[test]
    fn special_character_query_is_safe() {
        let validated = validate_global_search_query(&GlobalSearchRequest {
            query: "\"unclosed OR NOT (".into(),
            ..GlobalSearchRequest::default()
        })
        .expect("validated");
        assert_eq!(validated.query, "\"unclosed OR NOT (");
        let response = run_global_search(&[], &validated);
        assert!(response.hits.is_empty());
    }

    #[test]
    fn rejects_invalid_limit_and_kind() {
        let limit_err = validate_global_search_query(&GlobalSearchRequest {
            query: "example".into(),
            limit: Some(0),
            ..GlobalSearchRequest::default()
        })
        .expect_err("limit");
        assert!(limit_err.to_string().contains("limit"));
        let kind_err = validate_global_search_query(&GlobalSearchRequest {
            query: "example".into(),
            kinds: Some("page".into()),
            ..GlobalSearchRequest::default()
        })
        .expect_err("kind");
        assert!(kind_err.to_string().contains("unknown search kind"));
    }

    #[test]
    fn artifact_kind_is_searchable() {
        let investigation = investigation("Alpha", Marking::TlpGreen);
        let mut data = empty_data(investigation);
        data.artifacts.push(Artifact {
            id: Uuid::new_v4(),
            investigation_id: data.investigation.id,
            seq: 1,
            page_id: None,
            kind: ArtifactKind::File,
            name: "capture-pivot.bin".into(),
            path: "files/capture-pivot.bin".into(),
            mime: Some("application/octet-stream".into()),
            size_bytes: 12,
            sha256: Some("abc123".into()),
            fields: Default::default(),
            source_id: None,
            created_at: now(),
        });
        let visible = visible_case_for_search(&data, None);
        let validated = validate_global_search_query(&GlobalSearchRequest {
            query: "capture-pivot".into(),
            kinds: Some("artifact".into()),
            limit: Some(10),
            ..GlobalSearchRequest::default()
        })
        .expect("validated");
        let response = run_global_search(
            &[GlobalSearchCaseInput {
                original: data,
                visible,
            }],
            &validated,
        );
        assert_eq!(response.hits.len(), 1);
        assert_eq!(response.hits[0].kind, GlobalSearchKind::Artifact);
        assert_eq!(response.hits[0].deep_link_studio, "evidenceVault");
        assert_eq!(response.hits[0].provenance, "COL");
    }
}
