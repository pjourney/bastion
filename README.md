<div align="center">

<img src="docs/images/bastion-mark.svg" alt="Bastion star-fort mark" width="72" height="72">

# Bastion

A local-first workbench for open-source intelligence investigations.

[![CI](https://github.com/pjourney/bastion/actions/workflows/ci.yml/badge.svg)](https://github.com/pjourney/bastion/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Latest release](https://img.shields.io/github/v/release/pjourney/bastion)](https://github.com/pjourney/bastion/releases)
[![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](https://www.rust-lang.org)

</div>

![Workspace Overview of the Example Corp demo case, with recommended workflows, case counts, provenance, and the SHA-256 audit chain](docs/images/hero.png)

Bastion is a local investigation workbench for OSINT analysts, threat-intelligence and security researchers, and investigators. Each case stays on your machine. Collection is passive. Every fact keeps its source.

## Graph and Search Around

Walk a case as a graph. Search Around expands a seed entity by hops, kinds, and link types, so a domain, its addresses, certificates, and operator stay on one canvas.

![Graph studio for the Example Corp case, showing Search Around controls and the linked infrastructure graph](docs/images/graph.png)

## Investigation Board

Lay out the working picture. Place entities, findings, sources, and notes on a canvas and draw the links that support the argument. The board stays with the case.

![Investigation Board for Example Corp with entities, a cited finding, a DNS source, and an analyst note](docs/images/board.png)

## Structured analysis

Score competing hypotheses against the evidence already in the case. ACH Studio ranks explanations by how well they survive the record. Blind Spots shows where coverage is thin, so the next collection step is a deliberate choice.

![ACH Studio matrix comparing three hypotheses against findings and sources in the Example Corp case](docs/images/analysis.png)

## Offline forensics

Inspect packet captures, scan artifacts with the built-in signature pack, and review ELF, PE, and Mach-O binaries without executing them. These studios never capture live traffic.

![Packet Forensics studio dissecting the built-in sample capture, with the protocol tree and hex view](docs/images/forensics.png)

## Release with confidence

Compare what a viewer may see with the ceiling you intend to publish. Redaction Diff lists what would be kept or withheld. Release Gate checks the case before export.

![Redaction Diff for Example Corp comparing a TLP:AMBER baseline with a TLP:CLEAR release target](docs/images/release.png)

## Guided workflows and the command palette

Start from a goal: triage a new target, resolve identities, trace infrastructure, test hypotheses, brief a release, or sweep across cases. `Ctrl+K` / `Cmd+K` opens the command palette for any studio or workflow.

![Command palette listing guided workflows and studios over the Example Corp workspace](docs/images/workflows.png)

## Built for trust

- Collection is passive. Built-in collectors use ordinary public lookups. Tools marked active are refused.
- Every record is labelled Collected, External, Analyst, or AI, and that label stays on the record.
- Each investigation appends an audit log chained with SHA-256.
- Merges, assertion winners, and AI proposals wait for an explicit human confirm.
- Investigation data stays on the machine that runs Bastion. There is no cloud account.

## Install

Prebuilt binaries are on [GitHub Releases](https://github.com/pjourney/bastion/releases). Checksums and platform notes are in [docs/install.md](docs/install.md).

With a Rust toolchain:

```bash
cargo install --git https://github.com/pjourney/bastion
```

From a clone:

```bash
git clone https://github.com/pjourney/bastion.git
cd bastion
cargo install --path .
```

Source builds need Rust 1.89 or newer. SQLite is bundled.

## Quickstart

From a clone of this repository, import the demo case into a throwaway directory and open the workbench:

```bash
export BASTION_DATA_DIR=/tmp/bastion-demo
bastion import examples/demo-case
bastion ui --case "Example Corp"
```

The demo case uses documentation addresses such as `example.com`. Import does not use the network. `bastion ui` serves the workbench on loopback.

## Documentation

| Document | What it covers |
| --- | --- |
| [User guide](docs/guide.md) | Workbench, collectors, CLI, and configuration |
| [Install](docs/install.md) | Release artifacts, checksums, and install paths |
| [Reference](docs/reference.md) | Paths, environment, CLI, architecture, and compatibility notes |
| [Architecture](docs/ARCHITECTURE.md) | Layers, data flow, and recorded decisions |
| [API](docs/api.md) | Localhost HTTP API |
| [MCP](docs/mcp.md) | MCP server for Claude Desktop, Cursor, and other agents |
| [Ontology](docs/ontology.md) | Types, properties, and link verbs |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and the pull-request bar.

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

Licensed under either of [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
