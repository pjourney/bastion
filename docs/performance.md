# Large-investigation performance

How Bastion stays responsive on investigations with tens of thousands of objects, and how those numbers were measured. Day-to-day scale notes for the TUI mutation budget live in [scale.md](scale.md).

## Methodology

1. Build a deterministic synthetic case with `bastion::synth` (seed `0xBA5710C45EED`). The generator is compiled for `cfg(test)` and the non-default `synth` feature. It is not part of the default library or the `bastion` binary.
2. Time each operation once in a release build with `cargo run --release --example synth_baseline --features synth -- 10000` (and `100000`).
3. Confirm the same operations with Criterion: `cargo bench --bench large_investigation --features synth`. Override sizes with `BASTION_BENCH_SIZES=10000,100000`. The default bench size is 10k.
4. Profile the 10k release timer with `perf record -g`. After the dense Brandes rewrite, exact `betweenness_centrality` was still about half of the sampled time on that mixed run, which is expected: exact Brandes remains `O(VE)`.
5. Keep exact outputs byte-identical at or below the documented node limit. `synth_200_equivalence_hashes_are_stable` locks SHA-256 hashes of resolution suggestions, Search Around, shortest paths, centrality, communities, and the redacted entity list. The centrality hash includes `method: exact`. The redaction manifest hash covers marking, totals, and counts; `redacted_at` is wall-clock and is excluded.
6. CI runs `ten_k_case_respects_work_and_row_caps`. That test asserts row counts, Search Around caps, path caps, FTS hit limits, and redaction rank. It does **not** assert wall-clock time.
7. Sampled betweenness quality is locked by `synth_10k_sampled_betweenness_matches_exact_ranking_and_is_deterministic`: two sampled runs must be byte-identical, top-20 overlap with exact Brandes must be at least 0.70, and Spearman rank correlation must be at least 0.90. The test does **not** assert wall-clock time.

The synthetic case uses RFC 5737 / RFC 3849 documentation addresses and `example.com` / `example.net` names only. Entity values are unique. Degree is power-law with four hubs. Objects carry mixed TLP markings. The investigation marking is unmarked so a TLP:GREEN ceiling can withhold higher-marked objects.

| Size | Entities | Relationships | Sources | Findings | Events | Assertions |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 10k | 10,000 | 30,000 | 1,250 | 500 | 400 | 4,786 |
| 100k | 100,000 | 300,000 | 12,500 | 5,000 | 4,000 | 47,819 |

## Machine

Measured on the Cloud Agent VM used for this change:

| Item | Value |
| --- | --- |
| OS | Linux 6.12.120+, x86_64 |
| CPU | 4 vCPU Intel Xeon Processor (KVM) |
| RAM | 15 GiB |
| Rust | 1.89.0 |
| SQLite | bundled, FTS5 |
| Build | `release` (`lto = "thin"`, stripped) |

Numbers are guides for this hardware, not SLAs.

## What was slow

On the 10k case, before the optimizations:

- Exact Brandes betweenness stored every source walk in `BTreeMap`s. Centrality took **397 s**.
- Resolution scanned every assertion for every entity and compared every same-kind pair for shared neighbors. Suggestions took **10.9 s**.
- Opening a case in the web UI issued nine HTTP reads. Most list handlers called `load_investigation`, so the store mutex serialized nine full snapshots (**1.86 s** of loads alone).
- `list_events` queried `event_entities` once per event.

`EXPLAIN QUERY PLAN` showed list queries already using `UNIQUE (investigation_id, seq)` or the existing investigation indexes. Schema stays at V19; a V20 index migration was not justified.

## What changed

| Hot path | Change | Output |
| --- | --- | --- |
| Brandes betweenness | Dense `Vec` indices, UUID-sorted neighbor order preserved, buffers reused across sources | Same scores and ranking |
| PageRank / k-core | Dense node indices instead of per-iteration `BTreeMap` walks | Same ranks, iteration count, and core numbers |
| Centrality report assembly | Entity lookup by UUID map instead of a linear scan per node | Same rows and sort order |
| Resolution candidates | Assertions indexed by entity; shared neighbors via an inverted non-hub index | Same suggestion set, scores, and evidence |
| HTTP case open | Entities, relationships, sources, findings, events, hypotheses (no ceiling), and proposals load only their tables | Same JSON as the previous snapshot slices |
| Event listing | One joined `event_entities` query per investigation | Same `entity_ids` order (`entity_id` ascending) |

Provenance, marking ceilings, Search Around caps, and deterministic ordering are unchanged. Hypothesis listing still loads and redacts the full snapshot when `max_marking` is set, because a ceiling can drop a hypothesis whose evidence was withheld.

## Before / after (10k, release one-shot)

Before numbers are the pre-optimization 10k release timer on this VM. The after generator also writes 400 events, so insert/load are not a pure apples-to-apples comparison; the hot-path wins are.

| Operation | Before (ms) | After (ms) | Speedup |
| --- | ---: | ---: | ---: |
| Resolution candidates | 10878 | 256 | 42.5× |
| Centrality (incl. Brandes) | 397323 | 11680 | 34.0× |
| Nine full snapshot loads | 1861 | 2004 | — |
| Targeted case-open lists | (nine full loads) | 212 | 8.8× vs nine loads |
| Load snapshot | 134 | 240 | — |
| FTS `example.com` (50 hits) | 2.7 | 6.1 | — |
| Search Around 1 hop (capped) | 21 | 19 | — |
| Search Around 2 hops (capped) | 31 | 31 | — |
| Search Around 3 hops (capped) | 57 | 57 | — |
| Shortest path | 212 | 286 | — |
| Communities | 242 | 216 | — |
| Graph workbench payload | 139 | 95 | — |
| Redaction at TLP:GREEN | 342 | 350 | — |
| Archive import | 2073 | 2922 | — |

Search Around from a hub still reports uncapped sizes 475 / 4273 / 9693 and returns at most 200 nodes and 400 edges.

The 10k centrality row in that table is exact Brandes after the dense-index rewrite (11.680 s). Sampled betweenness timings are in [Sampled betweenness](#sampled-betweenness).

## Criterion medians (10k, after)

`cargo bench --bench large_investigation --features synth -- --sample-size 10 --warm-up-time 1`

| Bench | Median |
| --- | ---: |
| `archive_import/10000` | 2.509 s |
| `fts_search/10000` | 5.661 ms |
| `resolution_candidates/10000` | 269.47 ms |
| `search_around/1hop/10000` | 21.976 ms |
| `search_around/2hop/10000` | 42.169 ms |
| `search_around/3hop/10000` | 79.301 ms |
| `shortest_path/10000` | 368.58 ms |
| `centrality_communities/centrality/10000` | 430.58 ms |
| `centrality_communities/communities/10000` | 123.48 ms |
| `graph_workbench/10000` | 96.723 ms |
| `redaction/10000` | 381.69 ms |
| `http_case_open/10000` | 578.17 ms |
| `load_snapshot/10000` | 237.09 ms |

`http_case_open` hits the nine endpoints the web UI loads on case open: entities, relationships, sources, findings, events, audit, hypotheses, audit verify, and proposals.

## 100k after (release one-shot)

| Operation | Time |
| --- | ---: |
| Generate | 15.5 s |
| Insert | 32.3 s |
| Load snapshot | 3.16 s |
| FTS | 46 ms |
| Resolution candidates | 24.8 s |
| Search Around 1 / 2 / 3 hops | 332 / 423 / 920 ms |
| Shortest path | 88.7 s |
| Centrality | 7.80 s |
| Communities | 5.07 s |
| Graph workbench | 707 ms |
| Redaction at TLP:GREEN | 95.8 s |
| Nine full snapshot loads | 29.1 s |
| Targeted case-open lists | 3.10 s |
| Archive import | 32.1 s |

The 100k centrality row above is the post-sampling release timer (7.80 s). Exact Brandes at 100k was 2370 s on this VM before sampling. Search Around, FTS, and case-open lists stay interactive because they are capped or table-scoped.

## Sampled betweenness

Exact Brandes stays in place when the undirected simple graph has at most **2,000** nodes (`EXACT_BETWEENNESS_NODE_LIMIT`). That cutoff comes from release measurements on this VM: 2k exact Brandes ≈ 212 ms and the full centrality report ≈ 274 ms; 5k exact Brandes ≈ 1.37 s and the report ≈ 1.57 s. Scores at or below 2,000 nodes remain the previous Brandes values.

Above 2,000 nodes the report uses Brandes–Pich pivot sampling with Riondato–Kornaropoulos `estimated_error` (`VD` upper-bounded by `N-1`, `δ = 0.05`, `c = 0.5`):

- 512 pivots (`BETWEENNESS_SAMPLE_PIVOTS`)
- SplitMix64 seed `0xBA5710C45EED` (`BETWEENNESS_SAMPLE_SEED`)
- Fisher–Yates shuffle of the UUID-sorted node list, then pivots processed in UUID order
- Same case ⇒ same pivots, scores, and JSON

The domain type and HTTP/CLI JSON carry an enum so an approximate result cannot be mistaken for exact:

```json
{ "method": "exact" }
{ "method": "sampled", "pivots": 512, "seed": 204883106225901, "estimated_error": 0.12 }
```

PageRank and k-core stay exact. After the dense rewrite they are not the 100k bottleneck: PageRank ≈ 437 ms, k-core ≈ 990 ms, sampled Brandes ≈ 6.2 s, full report ≈ 7.8 s.

The web UI starts `POST …/graph/centrality/jobs`, polls progress, and can cancel. `GET …/graph/centrality` remains the synchronous CLI/script path. Network Analytics shows the approximate badge only while Betweenness is the selected ranking; PageRank, degree, and k-core stay labeled exact.

### Quality (synth 10k, sampled vs exact)

| Metric | Measured | Documented minimum |
| --- | ---: | ---: |
| Top-20 overlap | 0.750 | 0.70 |
| Spearman rank correlation | 0.9260 | 0.90 |
| Two sampled runs | identical JSON | identical JSON |

### Before / after centrality (release one-shot)

Before is exact Brandes after the dense-index rewrite. After is exact Brandes at ≤ 2,000 nodes and 512-pivot sampling above that, plus dense PageRank / k-core and UUID entity lookup.

| Size | Before | After | Speedup |
| --- | ---: | ---: | ---: |
| 10k | 11.680 s | 0.428 s | 27.3× |
| 100k | 2370 s | 7.80 s | 304× |

Criterion 10k centrality median moved from 11.959 s to 430.58 ms.

## Re-run

```bash
cargo test --lib ten_k_case_respects_work_and_row_caps -- --nocapture
cargo run --release --example synth_baseline --features synth -- 10000
cargo bench --bench large_investigation --features synth
BASTION_BENCH_SIZES=100000 cargo bench --bench large_investigation --features synth -- resolution_candidates
```
