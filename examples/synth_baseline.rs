//! One-shot baseline timer for synthetic investigations. Not shipped.

use std::time::Instant;

use bastion::exchange::{ArchiveManifest, import_archive_as_new_case, parse_archive_json};
use bastion::model::{
    CentralitySort, DEFAULT_MAX_PATHS, GraphWorkbenchQuery, GraphWorkbenchStamp, Marking,
    PageRankParams, PathDirection, SearchAroundQuery, Workspace, centrality_report,
    detect_communities, redact_investigation, search_around, shortest_paths, suggest_resolutions,
};
use bastion::query::graph_workbench_view;
use bastion::storage::{SearchOptions, Store};
use bastion::synth::{SynthSpec, generate_case, insert_case};

fn ms(started: Instant) -> f64 {
    started.elapsed().as_secs_f64() * 1000.0
}

fn main() {
    let size: usize = std::env::args()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .unwrap_or(10_000);
    println!("size={size}");
    let started = Instant::now();
    let case = generate_case(SynthSpec::new(size));
    println!("generate_ms={:.3}", ms(started));
    println!(
        "entities={} relationships={} sources={} findings={} events={} assertions={}",
        case.data.entities.len(),
        case.data.relationships.len(),
        case.data.sources.len(),
        case.data.findings.len(),
        case.data.events.len(),
        case.data.property_assertions.len()
    );

    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("bastion.sqlite3");
    let mut store = Store::open(&path).expect("store");
    let started = Instant::now();
    insert_case(&mut store, &case).expect("insert");
    println!("insert_ms={:.3}", ms(started));

    let started = Instant::now();
    let loaded = store
        .load_investigation(case.investigation_id())
        .expect("load");
    println!("load_ms={:.3}", ms(started));
    let started = Instant::now();
    let workspace = Workspace::new(loaded.clone());
    println!("workspace_ms={:.3}", ms(started));

    let started = Instant::now();
    let page = store
        .search_case(
            case.investigation_id(),
            "example.com",
            SearchOptions::default(),
        )
        .expect("search");
    println!("fts_ms={:.3} hits={}", ms(started), page.hits.len());

    let started = Instant::now();
    let suggestions = suggest_resolutions(&loaded);
    println!(
        "resolution_ms={:.3} suggestions={}",
        ms(started),
        suggestions.len()
    );

    for hops in [1_u32, 2, 3] {
        let started = Instant::now();
        let mut query = SearchAroundQuery::new(vec![case.hub_id()], hops);
        query.node_cap = 200;
        query.edge_cap = 400;
        let result = search_around(&loaded, &query);
        println!(
            "search_around_{hops}_ms={:.3} nodes={} uncapped={}",
            ms(started),
            result.nodes.len(),
            result.uncapped_node_count
        );
    }

    let started = Instant::now();
    let to = loaded.entities[loaded.entities.len() / 2].id;
    let paths = shortest_paths(
        &loaded,
        case.hub_id(),
        to,
        PathDirection::Undirected,
        Some(8),
        DEFAULT_MAX_PATHS,
    )
    .expect("path");
    println!(
        "shortest_path_ms={:.3} paths={}",
        ms(started),
        paths.paths.len()
    );

    let started = Instant::now();
    let centrality = centrality_report(
        &loaded,
        PageRankParams::default(),
        CentralitySort::PageRank,
        Some(25),
    )
    .expect("centrality");
    println!(
        "centrality_ms={:.3} rows={} method={}",
        ms(started),
        centrality.entities.len(),
        centrality.betweenness_method.label()
    );

    let started = Instant::now();
    let communities = detect_communities(&loaded, Some(20));
    println!(
        "communities_ms={:.3} count={}",
        ms(started),
        communities.communities.len()
    );

    let started = Instant::now();
    let view = graph_workbench_view(
        &loaded,
        &GraphWorkbenchQuery {
            seed_id: Some(case.hub_id()),
            hops: Some(2),
            ..GraphWorkbenchQuery::default()
        },
        GraphWorkbenchStamp {
            max_marking: None,
            as_of: None,
            known_at: None,
            axis: Some(bastion::model::WorkbenchAxis::Valid),
            redaction: bastion::model::WorkbenchRedactionSummary::default(),
        },
    );
    println!("workbench_ms={:.3} nodes={}", ms(started), view.nodes.len());

    let started = Instant::now();
    let (redacted, manifest) = redact_investigation(&loaded, Marking::TlpGreen);
    println!(
        "redaction_ms={:.3} kept={} redacted={}",
        ms(started),
        redacted.entities.len(),
        manifest.total_redacted
    );

    let started = Instant::now();
    for _ in 0..9 {
        let _ = store
            .load_investigation(case.investigation_id())
            .expect("reload");
    }
    println!("nine_full_loads_ms={:.3}", ms(started));

    let started = Instant::now();
    let _ = store
        .list_entities(case.investigation_id())
        .expect("entities");
    let _ = store
        .list_relationships(case.investigation_id())
        .expect("relationships");
    let _ = store
        .list_sources(case.investigation_id())
        .expect("sources");
    let _ = store
        .list_findings(case.investigation_id())
        .expect("findings");
    let _ = store.list_events(case.investigation_id()).expect("events");
    let _ = store.list_audit(case.investigation_id()).expect("audit");
    let _ = store
        .list_hypotheses(case.investigation_id())
        .expect("hypotheses");
    let _ = store.verify_audit(case.investigation_id()).expect("verify");
    let _ = store
        .list_proposals(case.investigation_id())
        .expect("proposals");
    println!("targeted_case_open_ms={:.3}", ms(started));

    let json = serde_json::to_string(&ArchiveManifest::from_data(
        case.data.clone(),
        None,
        "2024-06-01T00:00:00Z".into(),
    ))
    .expect("json");
    let directory = tempfile::tempdir().expect("tempdir2");
    let path = directory.path().join("import.sqlite3");
    let mut store = Store::open(&path).expect("store2");
    let started = Instant::now();
    let manifest = parse_archive_json(&json).expect("parse");
    import_archive_as_new_case(&mut store, manifest, None).expect("import");
    println!("archive_import_ms={:.3}", ms(started));
    let _ = workspace;
}
