//! Deterministic synthetic investigations for tests and benches.
//!
//! Cases use documentation-range addresses (`192.0.2.0/24`, `198.51.100.0/24`,
//! `203.0.113.0/24`, `2001:db8::/32`) and example domains only. The generator is
//! compiled for `cfg(test)` and the non-default `synth` feature.

use chrono::{TimeZone, Utc};
use uuid::Uuid;

use crate::model::{
    Confidence, Entity, EntityKind, Event, Fields, Finding, Investigation, InvestigationData,
    Marking, OBJECT_MARKING_FIELD, PropertyAssertion, Provenance, Relationship, Source, SourceKind,
    TimelineKind, relation,
};

/// Default seed so benches and the CI guard share one case shape.
pub const DEFAULT_SEED: u64 = 0xBA57_10C4_5EED_u64;
/// Hub count. Search Around and shortest-path benches start from hub 0.
pub const HUB_COUNT: usize = 4;
/// Namespace for UUID v5 identifiers derived from `(seed, kind, index)`.
const SYNTH_NAMESPACE: Uuid = Uuid::from_bytes([
    0x62, 0x61, 0x73, 0x74, 0x69, 0x6f, 0x6e, 0x2d, 0x73, 0x79, 0x6e, 0x74, 0x68, 0x2d, 0x76, 0x31,
]);

/// Parameters for one synthetic investigation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SynthSpec {
    pub seed: u64,
    pub entity_count: usize,
}

impl SynthSpec {
    pub fn new(entity_count: usize) -> Self {
        Self {
            seed: DEFAULT_SEED,
            entity_count,
        }
    }

    pub fn with_seed(mut self, seed: u64) -> Self {
        self.seed = seed;
        self
    }
}

/// A generated case plus the hub entity ids used by graph benches.
#[derive(Clone, Debug)]
pub struct SynthCase {
    pub data: InvestigationData,
    pub hub_ids: Vec<Uuid>,
    pub seed: u64,
}

impl SynthCase {
    pub fn investigation_id(&self) -> Uuid {
        self.data.investigation.id
    }

    pub fn hub_id(&self) -> Uuid {
        self.hub_ids[0]
    }
}

/// Builds a realistic investigation: mixed kinds, ~3× relationships, sources,
/// findings, assertions, power-law degrees, hubs, and multiple TLP markings.
pub fn generate_case(spec: SynthSpec) -> SynthCase {
    let entity_count = spec.entity_count.max(HUB_COUNT + 8);
    let stamp = fixed_timestamp();
    let investigation_id = synth_uuid(spec.seed, "investigation", 0);
    let investigation = Investigation {
        id: investigation_id,
        name: format!("synth-{}-{}", entity_count, spec.seed),
        description: "Deterministic synthetic investigation for benches.".into(),
        tags: vec!["synth".into()],
        marking: Marking::Unmarked,
        created_at: stamp,
        updated_at: stamp,
    };
    let mut data = InvestigationData::empty(investigation);
    let source_count = (entity_count / 8).max(8);
    let finding_count = (entity_count / 20).max(4);
    data.sources = (0..source_count)
        .map(|index| synth_source(spec.seed, investigation_id, index, stamp))
        .collect();
    let mut rng = SplitMix64::new(spec.seed);
    let mut degrees = vec![0_usize; entity_count];
    data.entities = (0..entity_count)
        .map(|index| {
            synth_entity(
                spec.seed,
                investigation_id,
                index,
                entity_count,
                &data.sources,
                stamp,
            )
        })
        .collect();
    let hub_ids: Vec<Uuid> = (0..HUB_COUNT)
        .map(|index| data.entities[index].id)
        .collect();
    data.relationships = synth_relationships(
        spec.seed,
        investigation_id,
        &data.entities,
        &data.sources,
        &mut degrees,
        &mut rng,
        stamp,
    );
    data.findings = (0..finding_count)
        .map(|index| synth_finding(spec.seed, investigation_id, index, &data.sources, stamp))
        .collect();
    let event_count = (entity_count / 25).max(4);
    data.events = (0..event_count)
        .map(|index| {
            synth_event(
                spec.seed,
                investigation_id,
                index,
                &data.entities,
                &data.sources,
                stamp,
            )
        })
        .collect();
    data.property_assertions = synth_assertions(spec.seed, investigation_id, &data.entities, stamp);
    SynthCase {
        data,
        hub_ids,
        seed: spec.seed,
    }
}

/// Inserts a generated case into `store` with stable IDs.
pub fn insert_case(
    store: &mut crate::storage::Store,
    case: &SynthCase,
) -> color_eyre::eyre::Result<()> {
    store.insert_investigation_data(&case.data)
}

fn synth_entity(
    seed: u64,
    investigation_id: Uuid,
    index: usize,
    entity_count: usize,
    sources: &[Source],
    stamp: crate::model::Timestamp,
) -> Entity {
    let kind = entity_kind_for(index);
    let value = entity_value(&kind, index, entity_count);
    let mut fields = Fields::new();
    if let Some(marking) = object_marking(index) {
        fields.push(OBJECT_MARKING_FIELD, marking.as_str());
    }
    if matches!(kind, EntityKind::Person | EntityKind::Organization) {
        fields.push(
            "role",
            if index % 2 == 0 {
                "operator"
            } else {
                "contact"
            },
        );
    }
    let source_id = sources[index % sources.len()].id;
    Entity {
        id: synth_uuid(seed, "entity", index as u64),
        investigation_id,
        seq: (index as i64) + 1,
        kind,
        value,
        label: String::new(),
        notes: String::new(),
        provenance: provenance_for(index),
        fields,
        source_ids: vec![source_id],
        created_at: stamp,
        updated_at: stamp,
    }
}

fn entity_kind_for(index: usize) -> EntityKind {
    if index < HUB_COUNT {
        return match index {
            0 => EntityKind::Domain,
            1 => EntityKind::Organization,
            2 => EntityKind::Ip,
            _ => EntityKind::Person,
        };
    }
    match index % 20 {
        0..=7 => EntityKind::Domain,
        8..=10 => EntityKind::Hostname,
        11..=13 => EntityKind::Ip,
        14 => EntityKind::Email,
        15 => EntityKind::Username,
        16 => EntityKind::Url,
        17 => EntityKind::Organization,
        18 => EntityKind::Person,
        _ => EntityKind::Asn,
    }
}

fn entity_value(kind: &EntityKind, index: usize, entity_count: usize) -> String {
    match kind {
        EntityKind::Domain => {
            if index == 0 {
                "hub.example.com".into()
            } else {
                format!("n{index}.example.com")
            }
        }
        EntityKind::Hostname => {
            if index % 40 == 8 {
                format!("n{}.example.com", index.saturating_sub(1))
            } else {
                format!("h{index}.example.net")
            }
        }
        EntityKind::Ip => documentation_ip(index, entity_count),
        EntityKind::Email => format!("user{index}@example.com"),
        EntityKind::Username => format!("analyst{index}"),
        EntityKind::Url => format!("https://n{index}.example.com/profile"),
        EntityKind::Organization => {
            if index == 1 {
                "Example Holdings".into()
            } else {
                format!("Example Org {index}")
            }
        }
        EntityKind::Person => {
            if index == 3 {
                "Jane Example".into()
            } else {
                format!("Person {index} Example")
            }
        }
        EntityKind::Asn => format!("AS{}", 64496 + index),
        _ => format!("unknown-{index}"),
    }
}

fn documentation_ip(index: usize, _entity_count: usize) -> String {
    // RFC 5737 has 762 usable hosts across the three TEST-NETs. Larger cases
    // continue into the RFC 3849 documentation prefix so every IP stays unique.
    const IPV4_HOSTS: usize = 254 * 3;
    if index < IPV4_HOSTS {
        let block = index / 254;
        let host = (index % 254) + 1;
        return match block {
            0 => format!("192.0.2.{host}"),
            1 => format!("198.51.100.{host}"),
            _ => format!("203.0.113.{host}"),
        };
    }
    format!("2001:db8::{:x}", index - IPV4_HOSTS + 1)
}

fn object_marking(index: usize) -> Option<Marking> {
    match index % 17 {
        0 => Some(Marking::TlpRed),
        1 => Some(Marking::TlpAmberStrict),
        2 => Some(Marking::TlpGreen),
        3 => Some(Marking::TlpClear),
        _ => None,
    }
}

fn provenance_for(index: usize) -> Provenance {
    match index % 5 {
        0 => Provenance::Collected,
        1 => Provenance::External,
        2 => Provenance::Analyst,
        3 => Provenance::Analytical,
        _ => Provenance::Agent,
    }
}

fn synth_source(
    seed: u64,
    investigation_id: Uuid,
    index: usize,
    stamp: crate::model::Timestamp,
) -> Source {
    let mut fields = Fields::new();
    if index % 11 == 0 {
        fields.push(OBJECT_MARKING_FIELD, Marking::TlpRed.as_str());
    } else if index % 11 == 1 {
        fields.push(OBJECT_MARKING_FIELD, Marking::TlpGreen.as_str());
    }
    Source {
        id: synth_uuid(seed, "source", index as u64),
        investigation_id,
        seq: (index as i64) + 1,
        kind: SourceKind::Dns,
        title: format!("Synthetic DNS observation {index} for example.com"),
        url: Some(format!("https://dns.example.com/q/{index}")),
        retrieved_at: stamp,
        last_seen_at: Some(stamp),
        published_at: None,
        author: None,
        collector: Some("dns".into()),
        content_hash: Some(format!("{index:064x}")),
        snapshot_path: None,
        content: format!(
            "n{index}.example.com. 300 IN A {}",
            documentation_ip(index, 0)
        ),
        fields,
        notes: String::new(),
        provenance: Provenance::Collected,
        page_id: None,
        job_id: None,
        admiralty: None,
    }
}

fn synth_finding(
    seed: u64,
    investigation_id: Uuid,
    index: usize,
    sources: &[Source],
    stamp: crate::model::Timestamp,
) -> Finding {
    Finding {
        id: synth_uuid(seed, "finding", index as u64),
        investigation_id,
        seq: (index as i64) + 1,
        page_id: None,
        title: format!("Synthetic finding {index} mentions example.com"),
        details: format!("Observed n{index}.example.com during the synthetic collection."),
        confidence: Confidence::Medium,
        provenance: Provenance::Collected,
        source_ids: vec![sources[index % sources.len()].id],
        marking: if index % 9 == 0 {
            Marking::TlpRed
        } else {
            Marking::Unmarked
        },
        admiralty: None,
        created_at: stamp,
        updated_at: stamp,
    }
}

fn synth_event(
    seed: u64,
    investigation_id: Uuid,
    index: usize,
    entities: &[Entity],
    sources: &[Source],
    stamp: crate::model::Timestamp,
) -> Event {
    let mut fields = Fields::new();
    if index % 13 == 0 {
        fields.push(OBJECT_MARKING_FIELD, Marking::TlpAmber.as_str());
    }
    let entity_index = index % entities.len();
    let second = (entity_index + 1) % entities.len();
    let mut entity_ids = vec![entities[entity_index].id];
    if second != entity_index {
        entity_ids.push(entities[second].id);
    }
    entity_ids.sort();
    Event {
        id: synth_uuid(seed, "event", index as u64),
        investigation_id,
        seq: (index as i64) + 1,
        kind: TimelineKind::Observed,
        title: format!("Synthetic observation {index} on example.com"),
        description: format!("Linked n{entity_index}.example.com during synthetic collection."),
        started_at: stamp,
        ended_at: None,
        provenance: Provenance::Collected,
        source_id: Some(sources[index % sources.len()].id),
        page_id: None,
        fields,
        entity_ids,
        created_at: stamp,
    }
}

fn synth_assertions(
    seed: u64,
    investigation_id: Uuid,
    entities: &[Entity],
    stamp: crate::model::Timestamp,
) -> Vec<PropertyAssertion> {
    let mut assertions = Vec::new();
    let mut seq = 0_u64;
    for entity in entities {
        for (key, value) in entity.fields.iter() {
            assertions.push(PropertyAssertion {
                id: synth_uuid(seed, "assertion", seq),
                investigation_id,
                entity_id: entity.id,
                key: key.to_string(),
                value: value.to_string(),
                provenance: entity.provenance,
                confidence: Confidence::Medium,
                source_id: entity.source_ids.first().copied(),
                asserted_by: "synth".into(),
                asserted_at: stamp,
                superseded_at: None,
                superseded_by: None,
                valid_from: None,
                valid_to: None,
                admiralty: None,
            });
            seq += 1;
        }
        if entity.seq % 7 == 0 {
            assertions.push(PropertyAssertion {
                id: synth_uuid(seed, "assertion", seq),
                investigation_id,
                entity_id: entity.id,
                key: "seen".into(),
                value: "synthetic".into(),
                provenance: Provenance::Collected,
                confidence: Confidence::Low,
                source_id: entity.source_ids.first().copied(),
                asserted_by: "synth".into(),
                asserted_at: stamp,
                superseded_at: None,
                superseded_by: None,
                valid_from: None,
                valid_to: None,
                admiralty: None,
            });
            seq += 1;
        }
    }
    assertions
}

fn synth_relationships(
    seed: u64,
    investigation_id: Uuid,
    entities: &[Entity],
    sources: &[Source],
    degrees: &mut [usize],
    rng: &mut SplitMix64,
    stamp: crate::model::Timestamp,
) -> Vec<Relationship> {
    let entity_count = entities.len();
    let target = entity_count.saturating_mul(3);
    let mut seen = std::collections::HashSet::new();
    let mut relationships = Vec::with_capacity(target);
    // Ring among hubs so every hub is reachable.
    for index in 0..HUB_COUNT {
        push_relationship(
            seed,
            investigation_id,
            entities,
            sources,
            degrees,
            &mut seen,
            &mut relationships,
            index,
            (index + 1) % HUB_COUNT,
            stamp,
        );
    }
    // Give each hub a starting degree so preferential attachment has mass.
    for hub in 0..HUB_COUNT {
        for spoke in 0..32 {
            let target_index = HUB_COUNT + (hub * 32 + spoke) % (entity_count - HUB_COUNT);
            push_relationship(
                seed,
                investigation_id,
                entities,
                sources,
                degrees,
                &mut seen,
                &mut relationships,
                hub,
                target_index,
                stamp,
            );
        }
    }
    let mut cursor = HUB_COUNT;
    while relationships.len() < target {
        let from = cursor % entity_count;
        let to = preferential_target(degrees, rng, from);
        push_relationship(
            seed,
            investigation_id,
            entities,
            sources,
            degrees,
            &mut seen,
            &mut relationships,
            from,
            to,
            stamp,
        );
        cursor += 1;
        if cursor > target.saturating_mul(8) {
            break;
        }
    }
    relationships
}

#[allow(clippy::too_many_arguments)]
fn push_relationship(
    seed: u64,
    investigation_id: Uuid,
    entities: &[Entity],
    sources: &[Source],
    degrees: &mut [usize],
    seen: &mut std::collections::HashSet<(usize, usize, &'static str)>,
    relationships: &mut Vec<Relationship>,
    from: usize,
    to: usize,
    stamp: crate::model::Timestamp,
) {
    if from == to {
        return;
    }
    let kind = relationship_kind(relationships.len());
    let (left, right) = if from < to { (from, to) } else { (to, from) };
    if !seen.insert((left, right, kind)) {
        return;
    }
    let index = relationships.len();
    degrees[from] += 1;
    degrees[to] += 1;
    relationships.push(Relationship {
        id: synth_uuid(seed, "relationship", index as u64),
        investigation_id,
        seq: (index as i64) + 1,
        from_id: entities[from].id,
        to_id: entities[to].id,
        kind: kind.into(),
        provenance: provenance_for(index),
        confidence: Confidence::Medium,
        notes: String::new(),
        source_ids: vec![sources[index % sources.len()].id],
        created_at: stamp,
        valid_from: None,
        valid_to: None,
    });
}

fn relationship_kind(index: usize) -> &'static str {
    match index % 5 {
        0 => relation::ASSOCIATED_WITH,
        1 => relation::RESOLVES_TO,
        2 => relation::MENTIONS,
        3 => relation::LINKS_TO,
        _ => relation::OPERATED_BY,
    }
}

fn preferential_target(degrees: &[usize], rng: &mut SplitMix64, avoid: usize) -> usize {
    let total: usize = degrees.iter().sum::<usize>().max(1);
    let mut ticket = (rng.next_u64() as usize) % total;
    for (index, degree) in degrees.iter().enumerate() {
        if index == avoid {
            continue;
        }
        if ticket < degree.saturating_add(1) {
            return index;
        }
        ticket = ticket.saturating_sub(degree.saturating_add(1));
    }
    (avoid + 1) % degrees.len()
}

fn synth_uuid(seed: u64, kind: &str, index: u64) -> Uuid {
    Uuid::new_v5(
        &SYNTH_NAMESPACE,
        format!("{seed}:{kind}:{index}").as_bytes(),
    )
}

fn fixed_timestamp() -> crate::model::Timestamp {
    Utc.with_ymd_and_hms(2024, 6, 1, 0, 0, 0)
        .single()
        .expect("fixed timestamp")
}

/// Tiny deterministic PRNG. Not cryptographic.
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed | 1 }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// True when `value` is an RFC 5737 / RFC 3849 documentation address or an example host.
pub fn is_documentation_identifier(kind: &EntityKind, value: &str) -> bool {
    match kind {
        EntityKind::Ip => {
            value.starts_with("192.0.2.")
                || value.starts_with("198.51.100.")
                || value.starts_with("203.0.113.")
                || value.starts_with("2001:db8:")
        }
        EntityKind::Domain | EntityKind::Hostname => {
            value.ends_with(".example.com")
                || value.ends_with(".example.net")
                || value.ends_with(".example.org")
                || value == "example.com"
                || value == "example.net"
                || value == "example.org"
                || value == "hub.example.com"
        }
        EntityKind::Email => value.ends_with("@example.com") || value.ends_with("@example.net"),
        EntityKind::Url => {
            value.contains(".example.com/")
                || value.contains(".example.net/")
                || value.contains("://example.com/")
        }
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{SearchAroundQuery, search_around};
    use std::collections::HashSet;

    #[test]
    fn generate_case_is_deterministic_for_the_same_seed() {
        let spec = SynthSpec::new(200).with_seed(7);
        let left = generate_case(spec);
        let right = generate_case(spec);
        let left_json = serde_json::to_vec(&left.data).expect("left json");
        let right_json = serde_json::to_vec(&right.data).expect("right json");
        assert_eq!(left_json, right_json);
        assert_eq!(left.hub_ids, right.hub_ids);
    }

    #[test]
    fn generate_case_changes_when_the_seed_changes() {
        let left = generate_case(SynthSpec::new(200).with_seed(1));
        let right = generate_case(SynthSpec::new(200).with_seed(2));
        assert_ne!(left.data.entities[10].id, right.data.entities[10].id);
    }

    #[test]
    fn ten_k_shape_matches_the_investigation_invariants() {
        let case = generate_case(SynthSpec::new(10_000));
        assert_eq!(case.data.entities.len(), 10_000);
        let mut keys = HashSet::new();
        for entity in &case.data.entities {
            assert!(
                keys.insert((entity.kind.as_str().to_string(), entity.value.clone())),
                "duplicate entity {} {}",
                entity.kind.as_str(),
                entity.value
            );
        }
        let relationship_count = case.data.relationships.len();
        assert!(
            (27_000..=33_000).contains(&relationship_count),
            "expected ~3x relationships, got {relationship_count}"
        );
        assert!(!case.data.sources.is_empty());
        assert!(!case.data.findings.is_empty());
        assert!(!case.data.events.is_empty());
        assert!(!case.data.property_assertions.is_empty());
        assert_eq!(case.hub_ids.len(), HUB_COUNT);
        let markings: HashSet<_> = case
            .data
            .entities
            .iter()
            .map(|entity| entity.marking())
            .collect();
        assert!(markings.contains(&Marking::TlpRed));
        assert!(markings.contains(&Marking::TlpGreen));
        assert!(markings.contains(&Marking::TlpClear));
        for entity in &case.data.entities {
            assert!(
                is_documentation_identifier(&entity.kind, &entity.value),
                "non-documentation identifier {} {}",
                entity.kind.as_str(),
                entity.value
            );
        }
        let mut degrees = vec![0_usize; case.data.entities.len()];
        let index: std::collections::HashMap<_, _> = case
            .data
            .entities
            .iter()
            .enumerate()
            .map(|(i, entity)| (entity.id, i))
            .collect();
        for relationship in &case.data.relationships {
            degrees[index[&relationship.from_id]] += 1;
            degrees[index[&relationship.to_id]] += 1;
        }
        let hub_degree = degrees[0];
        let mut sorted = degrees.clone();
        sorted.sort_unstable();
        let median = sorted[sorted.len() / 2];
        assert!(
            hub_degree > median.saturating_mul(4),
            "hub degree {hub_degree} should dominate median {median}"
        );
        let mut query = SearchAroundQuery::new(vec![case.hub_id()], 1);
        query.node_cap = 200;
        query.edge_cap = 400;
        let around = search_around(&case.data, &query);
        assert!(around.nodes.len() <= 200);
        assert!(around.edges.len() <= 400);
        assert!(around.uncapped_node_count >= around.nodes.len());
    }

    /// Pretty Format 6 archive size of the synth 100k case, measured for cap headroom.
    const SYNTH_100K_ARCHIVE_BYTES: usize = 250_578_577;
    /// Pretty STIX 2.1 export size of the synth 100k case, measured for cap headroom.
    const SYNTH_100K_STIX_BYTES: u64 = 224_511_504;
    /// Previous archive JSON cap that could not re-import a 100k export.
    const PREVIOUS_ARCHIVE_CAP_BYTES: usize = 32 * 1024 * 1024;
    /// Previous STIX / batch cap that could not re-import a 10k STIX export.
    const PREVIOUS_STIX_CAP_BYTES: usize = 20 * 1024 * 1024;

    #[test]
    fn default_import_caps_have_headroom_above_synth_100k_exports() {
        const {
            assert!(crate::exchange::MAX_ARCHIVE_JSON_BYTES > SYNTH_100K_ARCHIVE_BYTES);
            assert!(crate::ingest::DEFAULT_MAX_BYTES > SYNTH_100K_STIX_BYTES);
            assert!(
                crate::exchange::MAX_ARCHIVE_JSON_BYTES
                    >= SYNTH_100K_ARCHIVE_BYTES.saturating_mul(2)
            );
            assert!(crate::ingest::DEFAULT_MAX_BYTES >= SYNTH_100K_STIX_BYTES.saturating_mul(2));
        }
        assert_eq!(
            crate::config::Config::default().import.max_archive_bytes,
            crate::exchange::MAX_ARCHIVE_JSON_BYTES as u64
        );
        assert_eq!(
            crate::config::Config::default().import.max_stix_bytes,
            crate::ingest::DEFAULT_MAX_BYTES
        );
        assert_eq!(
            crate::config::Config::default().collectors.max_ingest_bytes,
            crate::ingest::DEFAULT_MAX_BYTES
        );
    }

    #[test]
    fn import_cap_errors_name_size_limit_and_config_key() {
        let archive_error = crate::exchange::parse_archive_json_with_limit("{}", 1)
            .expect_err("archive cap")
            .to_string();
        assert!(archive_error.contains("2 bytes"), "{archive_error}");
        assert!(
            archive_error.contains("maximum is 1 bytes"),
            "{archive_error}"
        );
        assert!(
            archive_error.contains(crate::exchange::ARCHIVE_BYTES_CONFIG_KEY),
            "{archive_error}"
        );

        let stix_error = crate::ingest::parse_stix_with_limit("{}", "cap", 1)
            .expect_err("stix cap")
            .to_string();
        assert!(stix_error.contains("2 bytes"), "{stix_error}");
        assert!(stix_error.contains("maximum is 1 bytes"), "{stix_error}");
        assert!(
            stix_error.contains(crate::ingest::STIX_BYTES_CONFIG_KEY),
            "{stix_error}"
        );

        let batch_error = crate::ingest::parse_batch_json_with_limit(b"{}", "cap", 1)
            .expect_err("batch cap")
            .to_string();
        assert!(batch_error.contains("2 bytes"), "{batch_error}");
        assert!(batch_error.contains("maximum is 1 bytes"), "{batch_error}");
        assert!(
            batch_error.contains(crate::ingest::BATCH_BYTES_CONFIG_KEY),
            "{batch_error}"
        );
    }

    #[test]
    fn synth_10k_export_import_round_trips_under_default_caps() {
        round_trip_synth_export(10_000);
    }

    /// Synth 100k archive export/import is too slow for pull-request CI.
    /// Run with `cargo test --lib synth_100k_export_import -- --ignored --nocapture`.
    #[test]
    #[ignore = "synth 100k archive export/import is too slow for pull-request CI"]
    fn synth_100k_export_import_round_trips_under_default_caps() {
        round_trip_synth_export(100_000);
    }

    fn round_trip_synth_export(entity_count: usize) {
        let case = generate_case(SynthSpec::new(entity_count));
        let manifest = crate::exchange::ArchiveManifest::from_data(
            case.data.clone(),
            None,
            "2024-06-15T12:00:00.000+00:00".into(),
        );
        let archive_json =
            crate::exchange::serialize_archive_manifest(&manifest).expect("archive json");
        assert!(
            archive_json.len() <= crate::exchange::MAX_ARCHIVE_JSON_BYTES,
            "archive export is {} bytes; default cap is {}",
            archive_json.len(),
            crate::exchange::MAX_ARCHIVE_JSON_BYTES
        );
        if entity_count >= 100_000 {
            assert!(
                archive_json.len() > PREVIOUS_ARCHIVE_CAP_BYTES,
                "100k archive should exceed the previous 32 MiB cap"
            );
        }
        let parsed = crate::exchange::parse_archive_json(&archive_json).expect("parse archive");
        assert_eq!(parsed.data.entities.len(), case.data.entities.len());
        assert_eq!(
            parsed.data.relationships.len(),
            case.data.relationships.len()
        );

        let stix = serde_json::to_string_pretty(&crate::ingest::export_stix_bundle(&case.data))
            .expect("stix");
        assert!(
            (stix.len() as u64) <= crate::ingest::DEFAULT_MAX_BYTES,
            "STIX export is {} bytes; default cap is {}",
            stix.len(),
            crate::ingest::DEFAULT_MAX_BYTES
        );
        if entity_count >= 10_000 {
            assert!(
                stix.len() > PREVIOUS_STIX_CAP_BYTES,
                "synth STIX export should exceed the previous 20 MiB cap"
            );
        }
        crate::ingest::parse_stix(&stix, "synth-round-trip").expect("parse stix");

        let directory = tempfile::tempdir().expect("tempdir");
        let mut store = crate::storage::Store::open_in_memory().expect("store");
        insert_case(&mut store, &case).expect("insert");
        let files_root = directory.path().join("files");
        std::fs::create_dir_all(&files_root).expect("files");
        let export_dir = directory.path().join("archive");
        crate::exchange::export_investigation(
            &mut store,
            case.data.investigation.id,
            &files_root,
            &export_dir,
        )
        .expect("export");
        let exported_len = std::fs::metadata(export_dir.join(crate::exchange::MANIFEST_NAME))
            .expect("manifest")
            .len();
        assert!(exported_len <= crate::exchange::MAX_ARCHIVE_JSON_BYTES as u64);

        let mut imported = crate::storage::Store::open_in_memory().expect("imported");
        let paths = crate::paths::AppPaths::new(
            directory.path().join("cfg"),
            directory.path().join("data"),
        );
        paths.ensure_dirs().expect("dirs");
        let data = crate::exchange::import_investigation(&mut imported, &export_dir, &paths, false)
            .expect("import");
        assert_eq!(data.entities.len(), case.data.entities.len());
        assert_eq!(data.relationships.len(), case.data.relationships.len());
        assert_eq!(data.sources.len(), case.data.sources.len());
        assert_eq!(data.findings.len(), case.data.findings.len());
    }
}
