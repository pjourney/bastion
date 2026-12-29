# Reference

Detailed notes for install paths, the CLI, the workbench catalog, and compatibility. For a short introduction, start with the [README](../README.md). Day-to-day use is in the [user guide](guide.md).

## Contents

- [Compatibility names](#compatibility-names)
- [Paths and environment](#paths-and-environment)
- [Platform directories](#platform-directories)
- [Install notes](#install-notes)
- [First run](#first-run)
- [Workbench catalog](#workbench-catalog)
- [Keyboard chords](#keyboard-chords)
- [Collectors, playbooks, and analysis](#collectors-playbooks-and-analysis)
- [Schema and archives](#schema-and-archives)
- [Security and provenance](#security-and-provenance)
- [Architecture](#architecture)
- [CLI reference](#cli-reference)
- [MCP server](#mcp-server)
- [Doctor](#doctor)
- [Development](#development)

## Names

The binary and library crate are `bastion`. The database file is `bastion.sqlite3`. Portable archives use the `bastion-investigation` Format 6 manifest. On first launch, a pre-Bastion data directory or database is copied into the Bastion layout; retired environment variables are ignored and print a warning that names the `BASTION_*` replacement.

## Paths and environment

Override locations with `--config`, `--data-dir`, then `BASTION_*`:

| Setting | Precedence |
| --- | --- |
| Config file | `--config` → `BASTION_CONFIG` → platform config dir |
| Data directory | `--data-dir` → `BASTION_DATA_DIR` → `storage.data_dir` → platform default |
| API token | `--token` → `[api].token` → `BASTION_API_TOKEN` → ephemeral |

The default platform directories are under `bastion`. The database file is `bastion.sqlite3`.

## Platform directories

| Platform | Config | Data |
| --- | --- | --- |
| Linux | `~/.config/bastion/config.toml` | `~/.local/share/bastion/` |
| macOS | `~/Library/Application Support/bastion/config.toml` | `~/Library/Application Support/bastion/` |
| Windows | `%APPDATA%\bastion\config.toml` | `%APPDATA%\bastion\` |

On first launch, if the Bastion directory is missing and a pre-Bastion directory exists on that platform, Bastion copies that tree into the Bastion path above. The original files stay in place.

## Install notes

Linux and macOS, from a published tagged GitHub Release (checksum-verified into `~/.local/bin`). Pin both the script URL and `BASTION_VERSION` to the same tag:

```bash
BASTION_VERSION=v0.2.1 curl -fsSL https://raw.githubusercontent.com/pjourney/bastion/v0.2.1/scripts/install.sh | bash
```

Until the crate is on crates.io:

```bash
cargo binstall --git https://github.com/pjourney/bastion
```

Windows: download `bastion-x86_64-pc-windows-msvc.zip` from [Releases](https://github.com/pjourney/bastion/releases) and verify the `.sha256` file. Further install detail lives in [install.md](install.md).

## First run

Use a throwaway data directory:

```bash
mkdir -p /tmp/bastion-demo
bastion --data-dir /tmp/bastion-demo --config /tmp/bastion-demo/config.toml --version
bastion --data-dir /tmp/bastion-demo --config /tmp/bastion-demo/config.toml doctor
bastion --data-dir /tmp/bastion-demo --config /tmp/bastion-demo/config.toml import examples/demo-case
bastion --data-dir /tmp/bastion-demo --config /tmp/bastion-demo/config.toml ui --case "Example Corp" --no-open
```

`bastion ui` launches the embedded workbench on loopback (`127.0.0.1:8787` by default) and can select a case with `--case`. `bastion serve` binds `127.0.0.1:8743` by default and serves the same localhost API and SPA. `bastion mcp serve` speaks MCP on stdio, or Streamable HTTP with `--http`. `bastion` with no subcommand opens the terminal workbench. `bastion open "Example Corp"` opens that case in the terminal.

[`examples/demo-case/`](../examples/demo-case/) is a documentation-range fixture (`example.com`, `192.0.2.0/24`, including `192.0.2.1`). It already contains a cited graph, a resolved hostname, playbook output, and findings that cite sources. Import does not use the network.

## Workbench catalog

`bastion ui` opens the embedded workbench. The left rail starts in **Focused** mode: **Workflows** plus six task hubs. **All Tools (51)** restores the full studio catalog, grouped into six domains.

| Focused hub | Primary surface |
| --- | --- |
| **Overview** | Workspace, Mission Control |
| **Investigate** | Cross-Case Search, Dossier 360 |
| **Map & Graph** | Triad Workspace, Investigation Board |
| **Analyze** | ACH Studio, Blind Spots |
| **Collect** | Playbooks, Evidence Vault |
| **Brief & Release** | Briefing, Release Gate |

Guided workflows cover triage of a new target, identity resolution, infrastructure tracing, hypothesis and gap testing, TLP release briefing, and cross-case sweep. `⌘K` / `Ctrl+K` opens the command palette. Split View opens a second studio beside the primary pane.

| Workflow | What the analyst does | Surfaces |
| --- | --- | --- |
| Overview and guided workflows | Open a case, read recommended next actions, run a workflow | Workspace, Mission Control, Portfolio, Cases & Archives, Saved Views, Blueprints |
| Investigate and cross-case search | Pivot an identity, inspect assertions, search every visible case | Ontology, Dossier 360, Dossier, Compare, Identifiers, Resolution, Bulk Triage, Assertions, Cross-Case Search |
| Map, graph, and investigation board | Walk space, time, and analyst layout together | Triad, Graph, Geo Map, Investigation Board, Pathfinder, Ego Net, Relationships, Intel, Timeline, Replay, Anomalies, Snapshot Δ |
| Structured analytic tradecraft | Score competing hypotheses, record assumptions and warning indicators, inspect coverage gaps | ACH Studio, ACH Sim, OQL Studio, Query Builder, Briefing, Notebook, Lineage, Blind Spots; CLI `bastion hypothesis`, `bastion tradecraft` |
| Offline artifact forensics | Inspect captures, scan artifacts, review binaries, and review cited evidence already in the case | Packet Forensics, YARA Signatures, Binary Analysis, Evidence Vault; CLI `bastion pcap inspect\|promote`, `bastion yara rules\|scan`, `bastion binary inspect\|promote` |
| Classification and release | Compare a viewer ceiling to a release ceiling, then gate the export | Redaction Diff, Release Gate, Audit, Audit Chain, Governance, Case Diff, Collectors, AI Review, STIX Studio |

## Keyboard chords

`g` chords jump studios. Press `g`, then the second key within 1.2 seconds.

| Chord | Studio |
| --- | --- |
| `g o` | Workspace |
| `g g` | Graph |
| `g +` | Investigation Board |
| `g ~` | Packet Forensics |
| `g` then backtick | YARA Signatures |
| `g _` | Binary Analysis |

The full chord table is in the [user guide](guide.md#embedded-ui-keyboard-chords).

## Collectors, playbooks, and analysis

Typed bi-temporal ontology: entities, relationships, and per-property assertions carry valid time (`as_of`) and transaction time (`known_at`). Search Around expands a seed by hops, kinds, and link types on that snapshot.

Collector ids: `dns`, `rdap`, `http`, `tls`, `ct`, `ip`, `repository`, `file`, `email`, `username`, `subdomain`. Built-in playbooks: `domain-infra`, `mail-policy`, `cert-estate`, `repo-surface`.

Analytical engines include the ACH matrix and sensitivity simulator, typed OQL, k-shortest paths and min-cut chokepoints, ego-network extraction, missing-edge link prediction as `ANL` leads, temporal replay, z-score anomaly detection, identifier correlation, and cross-case pivot after marking-ceiling redaction. Exchange formats: STIX 2.1, GraphML, CSV, Markdown, HTML dossier, GeoJSON, and Format 6 archives.

## Schema and archives

Schema **V19** stores key assumptions, assumption links, and warning indicators. V18 stores investigation boards. V17 stores the immutable `entity_merges` ledger. Format 6 archives are unchanged by those local tables.

## Security and provenance

Built-in collectors are passive. Active tools and sidecars are refused. Subprocesses take an explicit argv and never go through a shell. Claude Code is invoked with `--tools ""`. Codex runs with `--sandbox read-only`.

Records are `collected`, `external`, `analyst` / `analytical`, or `agent`, rendered as `COL` / `EXT` / `ANL` / `AI`. Analytical derivations and AI inference stay labelled as such. Each investigation appends an audit log chained with SHA-256.

Untrusted collected material is sanitized before display and fenced as `<<<UNTRUSTED …>>>` before an agent sees it. Accepting a proposal is a separate step (`Shift+A` then `y` in the terminal workbench; `--yes` on the CLI). Accepted agent findings keep `agent` provenance.

TLP ceilings run from `TLP:CLEAR` through `TLP:RED`, plus `unmarked` and `TLP:AMBER+STRICT`. Queries, studios, and exports honour `--max-marking` / `--max-tlp` / `?max_marking=`. NATO Admiralty grades `A1`–`F6` attach to sources, findings, and assertions.

Identity resolution is advisory until an analyst confirms a merge. Confirmed merges write the reversible V17 ledger. Assertion conflict winners are advisory; apply requires a dry-run, then an audited write.

Human-in-the-loop review: agent output lands in the review queue. Accepting a proposal, merging identities, or applying an assertion winner requires an explicit confirm. Candidate pairs stay suggestions until an analyst acts.

`bastion release` signs a release tree with Ed25519 for offline verification.

## Architecture

```text
                 ┌─────────────────────────────────────────────┐
  terminal ────▶ │ tui/          event loop, rendering         │
  browser  ────▶ │ ui/ + web/    embedded React/TypeScript SPA │
  scripts  ────▶ │ cli/ + api/   clap commands, localhost HTTP │
                 ├─────────────────────────────────────────────┤
                 │ bastion library                              │
                 │   model/   ontology, provenance, tradecraft │
                 │   storage/ SQLite schema V19 (rusqlite)     │
                 │   collectors/, ingest/, playbook/, export/  │
                 └─────────────────────────────────────────────┘
```

The UI thread does not block on I/O. Collectors return a batch; `storage::apply` writes that batch in one transaction. Collectors do not touch SQLite themselves.

One process serves the CLI, the terminal workbench, the localhost HTTP API, and the embedded React/TypeScript workbench. Cases export as Format 6 investigation archives.

Further reading: [ARCHITECTURE.md](ARCHITECTURE.md), [schema.md](schema.md), [ontology.md](ontology.md), [api.md](api.md), [mcp.md](mcp.md).

## CLI reference

Global flags: `--config`, `--data-dir`, `--debug`, `--plain`, `--json`, `--yes`. `bastion help <command>` prints one command. `bastion` accepts the same arguments.

```text
bastion                                      # terminal workbench
bastion ui [--case NAME] [--no-open]         # embedded web workbench
bastion serve [--bind ADDR] [--token TOKEN]  # localhost ontology API
bastion mcp serve [--http ADDR] [--token TOKEN]  # MCP server (stdio by default)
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

`bastion --plain` (also `BASTION_PLAIN`) forces ASCII glyphs, no colour, and motion off. Day-to-day command detail lives in [guide.md](guide.md).

## MCP server

`bastion mcp serve` lets Claude Desktop, Cursor, and other MCP clients query investigations. Default transport is stdio. `--http ADDR` serves Streamable HTTP on `/mcp` with the same loopback, token, and Host/Origin rules as `bastion serve`. `[mcp].max_marking` defaults to `tlp:green`. Proposal tools only enqueue pending AI review items. Setup snippets: [mcp.md](mcp.md).

## Doctor

`doctor` reports the database, config file, log directory, and whether `claude`, `codex`, `dig`, `whois`, `git`, `gh`, `exiftool`, `curl`, `openssl`, `subfinder`, and `amass` are on `PATH`. Missing programs are optional. A database warning makes `doctor` exit non-zero.

## Development

Frontend checks run before Cargo so `web/dist` is embedded into the binary under test. Rust-only local builds still compile when `web/dist` is missing.

```bash
cd web && npm ci && npm run typecheck && npm test && npm run build && cd ..
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --features mcp-fake -- -D warnings
cargo test --all-targets --features mcp-fake
```

```bash
cargo run -- --data-dir /tmp/bastion-dev --config /tmp/bastion-dev/config.toml
```

Contributor workflow: [CONTRIBUTING.md](../CONTRIBUTING.md).

Licensed under either of Apache License, Version 2.0 ([LICENSE-APACHE](../LICENSE-APACHE)) or MIT license ([LICENSE-MIT](../LICENSE-MIT)), at your option.
