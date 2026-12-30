//! Criterion benches for large synthetic investigations.
//!
//! Run with: `cargo bench --bench large_investigation --features synth`

use std::hint::black_box;
use std::time::Duration;

use bastion::api;
use bastion::exchange::{ArchiveManifest, import_archive_as_new_case, parse_archive_json};
use bastion::model::{
    CentralitySort, DEFAULT_MAX_PATHS, GraphWorkbenchQuery, GraphWorkbenchStamp, Marking,
    PageRankParams, PathDirection, SearchAroundQuery, Workspace, centrality_report,
    detect_communities, redact_investigation, search_around, shortest_paths, suggest_resolutions,
};
use bastion::query::graph_workbench_view;
use bastion::storage::{SearchOptions, Store};
use bastion::synth::{SynthSpec, generate_case, insert_case};
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use tempfile::TempDir;
use tokio::runtime::Runtime;

fn bench_sizes() -> Vec<usize> {
    match std::env::var("BASTION_BENCH_SIZES") {
        Ok(raw) => raw
            .split(',')
            .filter_map(|part| part.trim().parse().ok())
            .filter(|count| *count > 0)
            .collect(),
        Err(_) => vec![10_000],
    }
}

fn seeded_store(entity_count: usize) -> (TempDir, Store, bastion::synth::SynthCase) {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("bastion.sqlite3");
    let mut store = Store::open(&path).expect("store");
    let case = generate_case(SynthSpec::new(entity_count));
    insert_case(&mut store, &case).expect("insert synth case");
    (directory, store, case)
}

fn archive_json(case: &bastion::synth::SynthCase) -> String {
    let manifest =
        ArchiveManifest::from_data(case.data.clone(), None, "2024-06-01T00:00:00Z".into());
    serde_json::to_string(&manifest).expect("archive json")
}

fn bench_archive_import(c: &mut Criterion) {
    let mut group = c.benchmark_group("archive_import");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(8));
    for size in bench_sizes() {
        let case = generate_case(SynthSpec::new(size));
        let json = archive_json(&case);
        group.bench_with_input(BenchmarkId::from_parameter(size), &json, |b, json| {
            b.iter_with_setup(
                || {
                    let directory = tempfile::tempdir().expect("tempdir");
                    let path = directory.path().join("bastion.sqlite3");
                    let store = Store::open(&path).expect("store");
                    (directory, store)
                },
                |(directory, mut store)| {
                    let manifest = parse_archive_json(json).expect("parse");
                    import_archive_as_new_case(&mut store, manifest, None).expect("import");
                    black_box(directory);
                },
            );
        });
    }
    group.finish();
}

fn bench_fts_search(c: &mut Criterion) {
    let mut group = c.benchmark_group("fts_search");
    for size in bench_sizes() {
        let (_dir, store, case) = seeded_store(size);
        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |b, _| {
            b.iter(|| {
                let page = store
                    .search_case(
                        case.investigation_id(),
                        "example.com",
                        SearchOptions::default(),
                    )
                    .expect("search");
                black_box(page.hits.len());
            });
        });
    }
    group.finish();
}

fn bench_resolution_candidates(c: &mut Criterion) {
    let mut group = c.benchmark_group("resolution_candidates");
    group.sample_size(10);
    for size in bench_sizes() {
        let case = generate_case(SynthSpec::new(size));
        group.bench_with_input(BenchmarkId::from_parameter(size), &case.data, |b, data| {
            b.iter(|| {
                let suggestions = suggest_resolutions(data);
                black_box(suggestions.len());
            });
        });
    }
    group.finish();
}

fn bench_search_around(c: &mut Criterion) {
    let mut group = c.benchmark_group("search_around");
    for size in bench_sizes() {
        let case = generate_case(SynthSpec::new(size));
        for hops in [1_u32, 2, 3] {
            group.bench_with_input(
                BenchmarkId::new(format!("{hops}hop"), size),
                &hops,
                |b, hops| {
                    b.iter(|| {
                        let mut query = SearchAroundQuery::new(vec![case.hub_id()], *hops);
                        query.node_cap = 200;
                        query.edge_cap = 400;
                        let result = search_around(&case.data, &query);
                        black_box(result.nodes.len());
                    });
                },
            );
        }
    }
    group.finish();
}

fn bench_shortest_path(c: &mut Criterion) {
    let mut group = c.benchmark_group("shortest_path");
    for size in bench_sizes() {
        let case = generate_case(SynthSpec::new(size));
        let from = case.hub_ids[0];
        let to = case.data.entities[case.data.entities.len() / 2].id;
        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |b, _| {
            b.iter(|| {
                let report = shortest_paths(
                    &case.data,
                    from,
                    to,
                    PathDirection::Undirected,
                    Some(8),
                    DEFAULT_MAX_PATHS,
                )
                .expect("path");
                black_box(report.paths.len());
            });
        });
    }
    group.finish();
}

fn bench_centrality_communities(c: &mut Criterion) {
    let mut group = c.benchmark_group("centrality_communities");
    group.sample_size(10);
    for size in bench_sizes() {
        let case = generate_case(SynthSpec::new(size));
        group.bench_with_input(BenchmarkId::new("centrality", size), &size, |b, _| {
            b.iter(|| {
                let report = centrality_report(
                    &case.data,
                    PageRankParams::default(),
                    CentralitySort::PageRank,
                    Some(25),
                )
                .expect("centrality");
                black_box(report.entities.len());
            });
        });
        group.bench_with_input(BenchmarkId::new("communities", size), &size, |b, _| {
            b.iter(|| {
                let report = detect_communities(&case.data, Some(20));
                black_box(report.communities.len());
            });
        });
    }
    group.finish();
}

fn bench_graph_workbench(c: &mut Criterion) {
    let mut group = c.benchmark_group("graph_workbench");
    for size in bench_sizes() {
        let case = generate_case(SynthSpec::new(size));
        let query = GraphWorkbenchQuery {
            seed_id: Some(case.hub_id()),
            hops: Some(2),
            ..GraphWorkbenchQuery::default()
        };
        let stamp = GraphWorkbenchStamp {
            max_marking: None,
            as_of: None,
            known_at: None,
            axis: Some(bastion::model::WorkbenchAxis::Valid),
            redaction: bastion::model::WorkbenchRedactionSummary::default(),
        };
        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |b, _| {
            b.iter(|| {
                let view = graph_workbench_view(&case.data, &query, stamp.clone());
                black_box(view.nodes.len());
            });
        });
    }
    group.finish();
}

fn bench_redaction(c: &mut Criterion) {
    let mut group = c.benchmark_group("redaction");
    for size in bench_sizes() {
        let case = generate_case(SynthSpec::new(size));
        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |b, _| {
            b.iter(|| {
                let (redacted, manifest) = redact_investigation(&case.data, Marking::TlpGreen);
                black_box((redacted.entities.len(), manifest.total_redacted));
            });
        });
    }
    group.finish();
}

fn bench_http_case_open(c: &mut Criterion) {
    let mut group = c.benchmark_group("http_case_open");
    group.sample_size(10);
    let runtime = Runtime::new().expect("runtime");
    for size in bench_sizes() {
        let (_dir, store, case) = seeded_store(size);
        let token = "bench-token";
        let router = api::router(store, token);
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        runtime.spawn(async move {
            axum::serve(listener, router).await.expect("serve");
        });
        let client = reqwest::Client::new();
        let base = format!("http://{addr}");
        let id = case.investigation_id();
        let paths = [
            format!("/v1/investigations/{id}/entities"),
            format!("/v1/investigations/{id}/relationships"),
            format!("/v1/investigations/{id}/sources"),
            format!("/v1/investigations/{id}/findings"),
            format!("/v1/investigations/{id}/events"),
            format!("/v1/investigations/{id}/audit"),
            format!("/v1/investigations/{id}/hypotheses"),
            format!("/v1/investigations/{id}/audit/verify"),
            format!("/v1/investigations/{id}/proposals"),
        ];
        group.bench_with_input(BenchmarkId::from_parameter(size), &paths, |b, paths| {
            b.iter(|| {
                runtime.block_on(async {
                    let mut total = 0_usize;
                    for path in paths {
                        let response = client
                            .get(format!("{base}{path}"))
                            .header("Authorization", "Bearer bench-token")
                            .send()
                            .await
                            .expect("http");
                        let bytes = response.bytes().await.expect("body");
                        total += bytes.len();
                    }
                    black_box(total);
                });
            });
        });
    }
    group.finish();
}

fn bench_load_snapshot(c: &mut Criterion) {
    let mut group = c.benchmark_group("load_snapshot");
    for size in bench_sizes() {
        let (_dir, store, case) = seeded_store(size);
        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |b, _| {
            b.iter(|| {
                let data = store
                    .load_investigation(case.investigation_id())
                    .expect("load");
                let workspace = Workspace::new(data);
                black_box(workspace.data.entities.len());
            });
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_archive_import,
    bench_fts_search,
    bench_resolution_candidates,
    bench_search_around,
    bench_shortest_path,
    bench_centrality_communities,
    bench_graph_workbench,
    bench_redaction,
    bench_http_case_open,
    bench_load_snapshot
);
criterion_main!(benches);
