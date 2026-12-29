# Changelog

## Unreleased

## 0.3.0 — 2026-12-29

Workbench release since 0.2.1. Bastion is the product name. The embedded web workbench ships 51 studios. MCP server and client connectors, Investigation Board, Packet Forensics, Binary Analysis, and YARA Signatures land in the same binary. SQLite schema is V19. Archive `FORMAT_VERSION` is 6.

### Highlights

- Embedded web workbench with 51 studios, Focused rail, guided workflows, Split View, and a command palette (`bastion ui`).
- Product rename to Bastion: crate and binary `bastion`, `BASTION_*` environment variables, `X-Bastion-Token`, and `bastion.sqlite3`.
- MCP server (`bastion mcp serve`) for local agents, and outbound MCP client connectors that run only tools classified passive.
- Investigation Board with SQLite V18 persistence, HTTP API, `bastion board` CLI, and interactive studio.
- Offline Packet Forensics, Binary Analysis, and YARA Signatures studios. These paths never capture live traffic and never execute artifacts.
- Code-split UI: studios lazy-load so the initial JavaScript payload stays small.
- Playwright end-to-end suite against the shipped `bastion ui` binary.

### Added

- Property assertions with per-property provenance and supersede history. FTS5 search across entities, sources, findings, notes, and events.
- Entity resolution: name and shared-attribute matching, property-conflict explanations, persisted not-same decisions, and a reversible merge ledger with safe unmerge. Certificate-to-host merges are dropped.
- Graph: shortest paths, common neighbours, components, bridges, centrality (PageRank, betweenness, k-core), communities, motifs, bounded cycles, ego-network diffs, and deterministic ANL link prediction.
- Bi-temporal ontology with `as_of` / `known_at` Search Around, time-travel scrubber, and as-of graph diff.
- Typed Ontology Query Language (OQL), saved views, and a visual query builder.
- Cross-case pivot index with marking isolation, TLP-isolated global search, and case overlap / bridge matrices.
- Passive collector snapshot delta-diffing. STIX 2.1 bundles, GraphML/CSV graph exports, and offline HTML dossiers.
- Custom per-case ontology schemas with strict conformance validation.
- SHA-256 hash-chained audit log with `bastion audit verify`. Marking-ceiling release with a redaction manifest. Ed25519 release signing and offline chain-of-custody verification (`bastion release`).
- Hypotheses and ACH evidence matrix. NATO Admiralty A1–F6 grading and corroboration detector. Pattern-of-life and temporal co-occurrence. Declarative passive watchlists and deterministic alerts.
- Key assumptions, assumption links, and warning indicators (schema V19). CLI: `bastion hypothesis`, `bastion tradecraft`.
- Terminal workbench surfaces for ACH, graph intel, OQL, and pivot.
- Embedded web studios covering workspace overview, Mission Control, portfolio, cross-case search, object explorer, timeline, graph, geo map, triad, ACH, OQL, query builder, intel, dossier, briefing, notebook, lineage, Dossier 360, pathfinder, compare, replay, health, bulk triage, relationships, evidence vault, assertions, release gate, redaction diff, binary analysis, case diff, ACH sensitivity, ego net, anomalies, identifiers, blind spots, blueprints, audit chain, snapshot delta, playbooks, governance, AI review, resolution, audit, STIX, cases and archives, saved views, collectors, packet forensics, YARA signatures, investigation board, and connectors.
- Graph Canvas 2.0: Search Around, structural overlays, presentation export, and pinned analytical lenses.
- Investigation Board HTTP API and `bastion board` CLI. Board links route around cards.
- Packet Forensics: `bastion pcap inspect|promote`. YARA Signatures: `bastion yara rules|scan`. Binary Analysis: `bastion binary inspect|promote`. Caps apply; promotion writes EXT provenance and audit rows.
- MCP server over stdio or Streamable HTTP. Query tools honour `[mcp].max_marking` (default `tlp:green`). Proposal tools enqueue pending AI review items and do not write collected facts.
- MCP client: `bastion mcp servers|tools|call`, Connectors studio, and `[[mcp.servers]]` config. Remote results land as pending proposals. Identities are never auto-merged.
- Case home action hub, next-best-action banner, and entity action bar. Keyboard chords (`g` then a second key) jump studios.
- Playwright coverage for the shipped UI binary, including a studio sweep generated from the workbench registry.

### Changed

- User-facing surfaces, docs, fixtures, and install URLs use Bastion names. Repository URLs point at `pjourney/bastion`.
- README rewritten as the product front page. The mark is a five-bastion star-fort. The workbench palette is institutional charcoal.
- Left rail groups studios into collapsible domains with an instant filter. Focused mode shows Workflows plus six task hubs; All Tools restores the 51-studio catalog.
- `serde_yaml` replaced with a pure-Rust YAML parser.
- Cargo and GitHub Actions dependencies updated, including a folded Dependabot bump.
- The in-repo `mcp-fake` server is test-only behind the non-default `mcp-fake` Cargo feature. Default builds, `cargo install`, and release archives ship only `bastion`.
- Schema migrations V7–V19 apply on open. Existing 0.2.1 databases upgrade in place.

### Fixed

- Unknown provenance is never coerced to collected.
- `cargo-audit` advisories and clippy gates cleared.
- Flaky Vitest races and wall-clock test bounds replaced with deterministic waits and work caps.

### Security

- Built-in collectors stay passive. Active tools and unclassified MCP tools are refused.
- Subprocesses take an explicit argv and never go through a shell. MCP stdio children start with a cleared environment.
- Untrusted collected and MCP text is sanitized and fenced before an agent sees it.
- Agent and MCP proposal tools only enqueue review-queue rows. Accepting a proposal, merging identities, or applying an assertion winner requires an explicit confirm.
- API clients send `Authorization: Bearer <token>` or `X-Bastion-Token`. The retired token header is rejected.
- Pre-Bastion environment variables are ignored and print one warning that names the `BASTION_*` replacement.
- Release archives omit `mcp-fake`.

### Breaking changes / Migration

- The crate and binary are `bastion`. The pre-Bastion alias binary is removed. Invoke `bastion`.
- Set `BASTION_DATA_DIR`, `BASTION_CONFIG`, `BASTION_API_TOKEN`, `BASTION_PLAIN`, and the other `BASTION_*` variables.
- Default config and data directories live under `bastion`. The database file is `bastion.sqlite3`.
- On first launch, if the Bastion directory or database is missing and a pre-Bastion layout exists, Bastion copies that tree into `bastion.sqlite3`, verifies the new database opens, and leaves the original files in place. A second launch is a no-op.
- New exports use `bastion-investigation` Format 6, `bastion-playbook`, `bastion-evidence-batch`, and `x-bastion-*` STIX properties. Import still accepts previous format tags and normalizes them. Version 1–5 archives still import.
- Install one-liners pin `BASTION_VERSION=v0.3.0` and the matching tagged `scripts/install.sh` URL. Do not fetch `install.sh` from `main`.

### Install

Linux aarch64 has no prebuilt archive; install from source. Until crates.io, use `cargo binstall --git https://github.com/pjourney/bastion`.

## 0.2.1 — 2026-10-15

Bugfixes on the 0.2.0 Evidence Cockpit. Production QA (#30) and a follow-up bug hunt (#31).

### Fixed

- Plain mode at 80×24 keeps Case NEXT and Graph edges. `BASTION_PLAIN` is presence-based (`1` / `yes` / `on` / `true` work; `false` / `0` / `no` / `off` do not abort).
- `--plain` / ASCII chrome: header crumbs, pane rules, review glyphs, graph seen-mark, three-dot ellipsis, and no colour.
- `--json` on `playbook list`, `team list`, `marking get`, `cooccur`, `doctor`, `config`, and `review list` (now includes `kind`, `short_ref`, `proposal_id`).
- Parallel CLI on one data dir no longer hits `database is locked` (skip redundant catalog backfill; 30s busy timeout).
- `cooccur --window` and huge `timeout_seconds` reject values that would overflow instead of panicking or silently saturating.
- UTF-8 input cursor no longer panics on a mid-code-unit index.
- Job apply writes to the job's investigation and page, not the open case. Missing investigation or apply errors persist `Failed`.
- Jobs lane lists only the open investigation's jobs.
- Playbook apply is one atomic transaction (evidence, proposals, automation).
- `marking set --entity UUID` stays in the named investigation.
- Import/export `copy_tree` skips symlinks instead of following them.
- Graph Object View uses the tree-walk selection, not the node-vector index.
- `--kind` / `?kind=` typos are rejected instead of becoming `Other`.
- Review-accept on a pipe still requires `--yes`.

### Install

Linux aarch64 has no prebuilt archive; install from source. Until crates.io, use `cargo binstall --git https://github.com/pjourney/bastion`.

## 0.2.0 — 2026-10-15

Evidence Cockpit UI. The workbench is now a three-pane analyst cockpit: Rail, Board, and Inspector.

### Added

- Three-pane layout with a 6-item rail: Case, Entities, Evidence, Graph, Review, Jobs (`1`–`6`).
- Review lane: AI, playbook, and merge proposals wait here. `Shift+A` then `y` accepts. Enter never writes.
- Five cockpit themes (Dark, Light, Mono, Phosphor, Amber) with 256/16-colour fallbacks. Preview without the TUI: `bastion theme preview` / `--all`.
- Evidence tables with filtering, sorting, and Inspector source chains on every selected object.
- Motion modes `full`, `reduced`, and `off` (`ui.motion`). Slow sessions degrade to reduced.
- Graph as an edge-labelled tree from the focused node (corroboration heat, not risk).
- CLI parity: `bastion review list|accept|reject` — accept requires `--yes` or an interactive `y`.
- `--plain` and `BASTION_PLAIN` for screen readers: ASCII glyphs, motion off, linear Rail / Board / Inspector.

### Changed

- Help is generated from the command registry. Ingest, playbooks, tools, settings, audit, and artifacts live in the palette (`Ctrl+K` / `:`).
- Forms and the agent prompt submit with `Ctrl+S`. Enter never writes.

### Breaking

- Removed standalone views: Notes, Artifacts, Audit, Sources, Pages, Agent, Tools, Settings, Timeline. Notes, sources, and history are Inspector tabs; the rest is the palette or a Board toggle (`t` for time).
- Removed keys: `p`, `v`, `r`, `i`, `b`, `o`/`d` on Welcome, `[` / `]`, `f`, `l`, `u`, and number keys `7`–`0`. Collect is `c`. There is no `ui.legacy_keys` fallback.
- Themes `default` and `high-contrast` are gone. Config still loads them as Cockpit Dark with an unknown-theme warning.
- Form and agent submit is `Ctrl+S`, not Enter.

### Install

Linux aarch64 has no prebuilt archive; install from source. Until crates.io, use `cargo binstall --git https://github.com/pjourney/bastion`.

## 0.1.0 — 2026-10-14

First tagged GitHub Release: linux x86_64, macOS x86_64 and aarch64, and Windows binaries plus SHA-256 checksums.
