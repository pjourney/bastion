//! Cheap CI guard and equivalence checks for large synthetic investigations.
//!
//! Caps are structural (row counts, hop limits, search caps). Wall-clock time is
//! never asserted.

use sha2::{Digest, Sha256};

use crate::model::{
    DEFAULT_MAX_PATHS, Marking, PathDirection, SearchAroundQuery, redact_investigation,
    search_around, shortest_paths, suggest_resolutions,
};
use crate::storage::{SearchOptions, Store};
use crate::synth::{SynthSpec, generate_case, insert_case};

fn sha256_json<T: serde::Serialize>(value: &T) -> String {
    let bytes = serde_json::to_vec(value).expect("json");
    hex::encode(Sha256::digest(bytes))
}

#[test]
fn synth_200_equivalence_hashes_are_stable() {
    let case = generate_case(SynthSpec::new(200));
    let suggestions = suggest_resolutions(&case.data);
    let mut query = SearchAroundQuery::new(vec![case.hub_id()], 2);
    query.node_cap = 200;
    query.edge_cap = 400;
    let around = search_around(&case.data, &query);
    let path = shortest_paths(
        &case.data,
        case.hub_ids[0],
        case.hub_ids[1],
        PathDirection::Undirected,
        Some(8),
        DEFAULT_MAX_PATHS,
    )
    .expect("path");
    let centrality = crate::model::centrality_report(
        &case.data,
        crate::model::PageRankParams::default(),
        crate::model::CentralitySort::PageRank,
        Some(25),
    )
    .expect("centrality");
    let communities = crate::model::detect_communities(&case.data, Some(20));
    let (redacted, manifest) = redact_investigation(&case.data, Marking::TlpGreen);
    assert_eq!(
        sha256_json(&suggestions),
        "857d69897908ee64ece7af14412c35afdce058a3ddf6e08d32f9e8f14c003e09"
    );
    assert_eq!(
        sha256_json(&around),
        "8efd0bf6c66318e7f05668da50b2da2019f293dbdb419d98c3425f48174e9016"
    );
    assert_eq!(
        sha256_json(&path),
        "547be5b234d03bd2d1b65c64488327394ae9785a6ab04324a7baa3f870c71f7d"
    );
    assert_eq!(
        sha256_json(&centrality),
        "b32907476cd215cfca9f162a059ebc9bc095e75cf2b308316ff233d1a43393d9"
    );
    assert_eq!(
        sha256_json(&communities),
        "01c1c88022c9445e0581bbb12fc161cb72d39806519d1e3acd060019b9982b1b"
    );
    assert_eq!(redacted.entities.len(), 176);
    // `redacted_at` is wall-clock; hash the stable release counts instead.
    let stable_manifest = serde_json::json!({
        "max_marking": manifest.max_marking,
        "total_redacted": manifest.total_redacted,
        "counts": manifest.counts,
    });
    assert_eq!(
        sha256_json(&stable_manifest),
        "36f8853c1dc905fb10331d223ece141743bf58eb5ad24dc8c045e9c005158817"
    );
    assert_eq!(
        sha256_json(&redacted.entities),
        "bbc419ce71644c81836889bc4a562e1f96e4ce76b33503112c0384ad039e8516"
    );
}

#[test]
fn ten_k_case_respects_work_and_row_caps() {
    let spec = SynthSpec::new(10_000);
    let case = generate_case(spec);
    assert_eq!(case.data.entities.len(), 10_000);
    assert!((27_000..=33_000).contains(&case.data.relationships.len()));

    let mut store = Store::open_in_memory().expect("store");
    insert_case(&mut store, &case).expect("insert");
    let loaded = store
        .load_investigation(case.investigation_id())
        .expect("load");
    assert_eq!(loaded.entities.len(), case.data.entities.len());
    assert_eq!(loaded.relationships.len(), case.data.relationships.len());
    assert_eq!(loaded.sources.len(), case.data.sources.len());
    assert_eq!(loaded.findings.len(), case.data.findings.len());
    assert_eq!(loaded.events.len(), case.data.events.len());
    assert_eq!(
        serde_json::to_value(
            store
                .list_entities(case.investigation_id())
                .expect("entities")
        )
        .expect("entities json"),
        serde_json::to_value(&loaded.entities).expect("loaded entities")
    );
    assert_eq!(
        serde_json::to_value(
            store
                .list_relationships(case.investigation_id())
                .expect("relationships")
        )
        .expect("relationships json"),
        serde_json::to_value(&loaded.relationships).expect("loaded relationships")
    );
    assert_eq!(
        serde_json::to_value(
            store
                .list_sources(case.investigation_id())
                .expect("sources")
        )
        .expect("sources json"),
        serde_json::to_value(&loaded.sources).expect("loaded sources")
    );
    assert_eq!(
        serde_json::to_value(
            store
                .list_findings(case.investigation_id())
                .expect("findings")
        )
        .expect("findings json"),
        serde_json::to_value(&loaded.findings).expect("loaded findings")
    );
    assert_eq!(
        serde_json::to_value(store.list_events(case.investigation_id()).expect("events"))
            .expect("events json"),
        serde_json::to_value(&loaded.events).expect("loaded events")
    );
    assert_eq!(
        serde_json::to_value(
            store
                .list_hypotheses(case.investigation_id())
                .expect("hypotheses")
        )
        .expect("hypotheses json"),
        serde_json::to_value(&loaded.hypotheses).expect("loaded hypotheses")
    );
    assert_eq!(
        serde_json::to_value(
            store
                .list_proposals(case.investigation_id())
                .expect("proposals")
        )
        .expect("proposals json"),
        serde_json::to_value(&loaded.proposals).expect("loaded proposals")
    );

    let page = store
        .search_case(
            case.investigation_id(),
            "example.com",
            SearchOptions::default(),
        )
        .expect("fts");
    assert!(page.hits.len() <= crate::storage::DEFAULT_SEARCH_LIMIT as usize);
    assert!(!page.hits.is_empty());

    for hops in [1_u32, 2, 3] {
        let mut query = SearchAroundQuery::new(vec![case.hub_id()], hops);
        query.node_cap = 200;
        query.edge_cap = 400;
        let around = search_around(&loaded, &query);
        assert!(around.nodes.len() <= 200);
        assert!(around.edges.len() <= 400);
        assert!(around.uncapped_node_count <= loaded.entities.len());
        assert!(around.uncapped_edge_count <= loaded.relationships.len());
    }

    let path = shortest_paths(
        &loaded,
        case.hub_ids[0],
        case.hub_ids[3],
        PathDirection::Undirected,
        Some(8),
        DEFAULT_MAX_PATHS,
    )
    .expect("path");
    assert!(path.paths.len() <= DEFAULT_MAX_PATHS);
    for item in &path.paths {
        assert!(item.hops <= 8);
        assert!(item.entity_ids.len() <= 9);
    }

    let suggestions = suggest_resolutions(&loaded);
    assert!(suggestions.len() <= loaded.entities.len());

    let (redacted, manifest) = redact_investigation(&loaded, Marking::TlpGreen);
    assert!(redacted.entities.len() <= loaded.entities.len());
    assert!(manifest.counts.entities <= loaded.entities.len() as u64);
    assert!(redacted.entities.iter().all(|entity| {
        crate::model::effective_marking(redacted.investigation.marking, entity.marking())
            .sensitivity_rank()
            <= Marking::TlpGreen.sensitivity_rank()
    }));
}
