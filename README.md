# Bastion

Bastion is a local-first OSINT investigation ontology workbench and embedded web application written in Rust. It stores cases in bundled SQLite, collects only by passive observation, and keeps cryptographic provenance on every assertion.

[![CI](https://github.com/pjourney/bastion/actions/workflows/ci.yml/badge.svg)](https://github.com/pjourney/bastion/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](https://www.rust-lang.org)

The primary binary is `bastion`. `os-int` remains a compatibility alias. The library crate is `os_int`. The database file is `os-int.sqlite3`. Portable archives use the `os-int-investigation` Format 5 manifest.

## Why Bastion

- **Typed bi-temporal ontology and Search Around.** Entities, relationships, and per-property assertions carry valid time (`as_of`) and transaction time (`known_at`). Search Around expands a seed by hops, kinds, and link types on that snapshot.
- **Four-tier provenance and a SHA-256 custody log.** Records are `collected`, `external`, `analyst` / `analytical`, or `agent`, rendered as `COL` / `EXT` / `ANL` / `AI`. Analytical derivations and AI inference stay labelled as such. Each investigation appends an audit log chained with SHA-256.
- **Passive collection and offline forensics.** Built-in collectors issue ordinary DNS, RDAP, HTTP(S), TLS, certificate-transparency, and related public lookups. Tools and sidecars marked `active` are refused. Packet Forensics dissects offline PCAP / PCAPNG files. YARA Signatures scans artifacts with a built-in passive rule pack. Binary Analysis inspects ELF, PE, and Mach-O artifacts offline.
- **Human-in-the-loop review.** Agent output lands in the review queue. Accepting a proposal, merging identities, or applying an assertion winner requires an explicit confirm. Candidate pairs stay suggestions until an analyst acts.
- **Single local binary and portable archives.** One process serves the CLI, the terminal workbench, the localhost HTTP API, and the embedded React/TypeScript workbench. Cases export as Format 5 investigation archives. `bastion release` signs a release tree with Ed25519 for offline verification.

## Quickstart

Rust **1.89+**, edition 2024. SQLite is bundled. A first source build compiles the crate; the commands after install are the short path.

```bash
git clone https://github.com/pjourney/bastion.git
cd bastion
cargo install --path .
```

Linux and macOS, from a **published** tagged GitHub Release (checksum-verified into `~/.local/bin`). Pin both the script URL and `OS_INT_VERSION` to the same tag:

```bash
OS_INT_VERSION=v0.2.1 curl -fsSL https://raw.githubusercontent.com/pjourney/bastion/v0.2.1/scripts/install.sh | bash
```

Until the crate is on crates.io:

```bash
cargo binstall --git https://github.com/pjourney/bastion
```

Windows: download `os-int-x86_64-pc-windows-msvc.zip` from [Releases](https://github.com/pjourney/bastion/releases) and verify the `.sha256` file. Details: [docs/install.md](docs/install.md).

Use a throwaway data directory for the first run:

```bash
mkdir -p /tmp/bastion-demo
bastion --data-dir /tmp/bastion-demo --config /tmp/bastion-demo/config.toml --version
bastion --data-dir /tmp/bastion-demo --config /tmp/bastion-demo/config.toml doctor
bastion --data-dir /tmp/bastion-demo --config /tmp/bastion-demo/config.toml import examples/demo-case
bastion --data-dir /tmp/bastion-demo --config /tmp/bastion-demo/config.toml ui --case "Example Corp" --no-open
```

`bastion ui` launches the embedded workbench on loopback (`127.0.0.1:8787` by default) and can select a case with `--case`. `bastion serve` binds `127.0.0.1:8743` by default and serves the same localhost API and SPA. `bastion` with no subcommand opens the terminal workbench. `bastion open "Example Corp"` opens that case in the terminal.

[`examples/demo-case/`](examples/demo-case/) is a documentation-range fixture (`example.com`, `192.0.2.0/24`, including `192.0.2.1`). It already contains a cited graph, a resolved hostname, playbook output, and findings that cite sources. Import does not use the network.

`doctor` reports the database, config file, log directory, and whether `claude`, `codex`, `dig`, `whois`, `git`, `gh`, `exiftool`, `curl`, `openssl`, `subfinder`, and `amass` are on `PATH`. Missing programs are optional. A database warning makes `doctor` exit non-zero.

### Paths and environment

Override locations with `--config`, `--data-dir`, then `BASTION_*`, then `OS_INT_*`:

| Setting | Precedence |
| --- | --- |
| Config file | `--config` → `BASTION_CONFIG` → `OS_INT_CONFIG` → platform config dir |
| Data directory | `--data-dir` → `BASTION_DATA_DIR` → `OS_INT_DATA_DIR` → `storage.data_dir` → platform default |
| API token | `--token` → `[api].token` → `BASTION_API_TOKEN` → `OS_INT_API_TOKEN` → ephemeral |

If a `bastion` platform directory already exists, that directory is preferred. Otherwise the default stays under `os-int`. The database file remains `os-int.sqlite3`.

| Platform | Config | Data |
| --- | --- | --- |
| Linux | `~/.config/os-int/config.toml` | `~/.local/share/os-int/` |
| macOS | `~/Library/Application Support/os-int/config.toml` | `~/Library/Application Support/os-int/` |
| Windows | `%APPDATA%\os-int\config.toml` | `%APPDATA%\os-int\` |

## Workbench and core capabilities

`bastion ui` opens the embedded workbench. The left rail starts in **Focused** mode: **Workflows** plus six task hubs. **All Tools (50)** restores the full studio catalog, grouped into six domains (`web/src/components/leftRailGroups.ts`).

| Focused hub | Primary surface |
| --- | --- |
| **Overview** | Workspace, Mission Control |
| **Investigate** | Cross-Case Search, Dossier 360 |
| **Map & Graph** | Triad Workspace, Investigation Board |
| **Analyze** | ACH Studio, Blind Spots |
| **Collect** | Playbooks, Evidence Vault |
| **Brief & Release** | Briefing, Release Gate |

Guided workflows cover triage of a new target, identity resolution, infrastructure tracing, hypothesis and gap testing, TLP release briefing, and cross-case sweep. `⌘K` / `Ctrl+K` opens the command palette. `g` chords jump studios (`g o` Workspace, `g g` Graph, `g +` Investigation Board, `g ~` Packet Forensics, `g` then backtick for YARA Signatures, `g _` Binary Analysis). Split View opens a second studio beside the primary pane.

| Workflow | What the analyst does | Surfaces |
| --- | --- | --- |
| Overview and guided workflows | Open a case, read recommended next actions, run a workflow | Workspace, Mission Control, Portfolio, Cases & Archives, Saved Views, Blueprints |
| Investigate and cross-case search | Pivot an identity, inspect assertions, search every visible case | Ontology, Dossier 360, Dossier, Compare, Identifiers, Resolution, Bulk Triage, Assertions, Cross-Case Search |
| Map, graph, and investigation board | Walk space, time, and analyst layout together | Triad, Graph, Geo Map, Investigation Board, Pathfinder, Ego Net, Relationships, Intel, Timeline, Replay, Anomalies, Snapshot Δ |
| Structured analytic tradecraft | Score competing hypotheses, record assumptions and warning indicators, inspect coverage gaps | ACH Studio, ACH Sim, OQL Studio, Query Builder, Briefing, Notebook, Lineage, Blind Spots; CLI `bastion hypothesis`, `bastion tradecraft` |
| Offline artifact forensics | Inspect captures, scan artifacts, review binaries, and review cited evidence already in the case | Packet Forensics, YARA Signatures, Binary Analysis, Evidence Vault; CLI `bastion pcap inspect\|promote`, `bastion yara rules\|scan`, `bastion binary inspect\|promote` |
| Classification and release | Compare a viewer ceiling to a release ceiling, then gate the export | Redaction Diff, Release Gate, Audit, Audit Chain, Governance, Case Diff, Collectors, AI Review, STIX Studio |

Schema **V19** stores key assumptions, assumption links, and warning indicators. V18 stores investigation boards. V17 stores the immutable `entity_merges` ledger. Format 5 archives are unchanged by those local tables.

Analytical engines include the ACH matrix and sensitivity simulator, typed OQL, k-shortest paths and min-cut chokepoints, ego-network extraction, missing-edge link prediction as `ANL` leads, temporal replay, z-score anomaly detection, identifier correlation, and cross-case pivot after marking-ceiling redaction. Exchange formats: STIX 2.1, GraphML, CSV, Markdown, HTML dossier, GeoJSON, and Format 5 archives.

Collector ids: `dns`, `rdap`, `http`, `tls`, `ct`, `ip`, `repository`, `file`, `email`, `username`, `subdomain`. Built-in playbooks: `domain-infra`, `mail-policy`, `cert-estate`, `repo-surface`.

## Security and provenance model

Built-in collectors are passive. Active tools and sidecars are refused. Subprocesses take an explicit argv and never go through a shell. Claude Code is invoked with `--tools ""`. Codex runs with `--sandbox read-only`.

Untrusted collected material is sanitized before display and fenced as `<<<UNTRUSTED …>>>` before an agent sees it. Accepting a proposal is a separate step (`Shift+A` then `y` in the terminal workbench; `--yes` on the CLI). Accepted agent findings keep `agent` provenance.

TLP ceilings run from `TLP:CLEAR` through `TLP:RED`, plus `unmarked` and `TLP:AMBER+STRICT`. Queries, studios, and exports honour `--max-marking` / `--max-tlp` / `?max_marking=`. NATO Admiralty grades `A1`–`F6` attach to sources, findings, and assertions.

Identity resolution is advisory until an analyst confirms a merge. Confirmed merges write the reversible V17 ledger. Assertion conflict winners are advisory; apply requires a dry-run, then an audited write.

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Architecture and data model

```text
                 ┌─────────────────────────────────────────────┐
  terminal ────▶ │ tui/          event loop, rendering         │
  browser  ────▶ │ ui/ + web/    embedded React/TypeScript SPA │
  scripts  ────▶ │ cli/ + api/   clap commands, localhost HTTP │
                 ├─────────────────────────────────────────────┤
                 │ os_int library                              │
                 │   model/   ontology, provenance, tradecraft │
                 │   storage/ SQLite schema V19 (rusqlite)     │
                 │   collectors/, ingest/, playbook/, export/  │
                 └─────────────────────────────────────────────┘
```

The UI thread does not block on I/O. Collectors return a batch; `storage::apply` writes that batch in one transaction. Collectors do not touch SQLite themselves.

Further reading: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/schema.md](docs/schema.md), [docs/ontology.md](docs/ontology.md), [docs/api.md](docs/api.md).

## CLI reference

Global flags: `--config`, `--data-dir`, `--debug`, `--plain`, `--json`, `--yes`. `bastion help <command>` prints one command. `os-int` accepts the same arguments.

```text
bastion                                      # terminal workbench
bastion ui [--case NAME] [--no-open]         # embedded web workbench
bastion serve [--bind ADDR] [--token TOKEN]  # localhost ontology API
bastion new "Example Corp" -d "Public site"
bastion collect domain example.com --investigation "Example Corp"
bastion ingest ./bundle.json --format stix --investigation "Example Corp"
bastion playbook run domain-infra --investigation "Example Corp" --target example.com
bastion oql 'kind = domain AND degree >= 1' --case "Example Corp"
bastion search-around "Example Corp" E-1 --hops 2
bastion search-global example.com --max-tlp TLP:CLEAR
bastion graph path "Example Corp" E-1 E-5
bastion pivot lookup example.com
bastion board list --case "Example Corp"
bastion tradecraft list --case "Example Corp"
bastion pcap inspect ./capture.pcap --json
bastion yara rules
bastion yara scan ./artifact.bin --json
bastion report "Example Corp" --format markdown -o ./example.md
bastion export "Example Corp" --format stix -o ./bundle.json
bastion marking get "Example Corp"
bastion audit verify "Example Corp"
bastion release keygen -o ./operator
bastion release sign ./export --key ./operator --case "Example Corp"
bastion release verify ./export --attestation ./export/release-attestation.json --public-key ./operator.pub
bastion doctor
```

`bastion --plain` (also `BASTION_PLAIN` / `OS_INT_PLAIN`) forces ASCII glyphs, no colour, and motion off. Day-to-day command detail lives in [docs/guide.md](docs/guide.md).

## Documentation

| Document | What it covers |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Layers, data flow, storage, and recorded decisions |
| [docs/guide.md](docs/guide.md) | Workbench, collectors, CLI, and configuration |
| [docs/ontology-exchange.md](docs/ontology-exchange.md) | Format 5 archive, Evidence Batch, STIX / GraphML / CSV / HTML |
| [docs/install.md](docs/install.md) | Release artifacts and install paths |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development setup and pull-request bar |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting and trust boundaries |

Also: [docs/ontology.md](docs/ontology.md) · [docs/schema.md](docs/schema.md) · [docs/plugins.md](docs/plugins.md) · [VISION.md](VISION.md)

## Development, testing, and license

Frontend checks run before Cargo so `web/dist` is embedded into the binary under test. Rust-only local builds still compile when `web/dist` is missing.

```bash
cd web && npm ci && npm run typecheck && npm test && npm run build && cd ..
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

```bash
cargo run -- --data-dir /tmp/bastion-dev --config /tmp/bastion-dev/config.toml
```

Contributor workflow: [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
