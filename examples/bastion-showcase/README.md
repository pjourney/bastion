# Bastion Showcase case

A **full-spectrum** documentation-range fixture for the embedded Bastion SPA. It uses only RFC 2606 domains (`*.example`), RFC 5737 / RFC 3849 addresses, and synthetic people/orgs — zero real-world PII and no live collection.

Opening the UI against this case immediately lights every workbench:

| Workbench | What’s seeded |
| --- | --- |
| Overview / Ontology | Multi-kind entities (`Organization`, `Domain`, `Ip`, `Person`, `Location`, `Asn`, `Certificate`) with mixed provenance (`COL` / `EXT` / `ANL` / `AI`) and TLP markings |
| Graph + Link Prediction | Multi-hop shared neighbors so `graph/predict` returns analytical leads |
| Geospatial Map | WGS-84 `lat`/`lon` points and great-circle arcs |
| Timeline / Triad | Chronological events & findings across multiple days |
| ACH Matrix | ≥2 competing hypotheses with linked evidence |
| Snapshots Studio | ≥2 DNS collector snapshots with distinct content hashes |
| Governance | ≥1 passive watchlist rule |
| Proposals | ≥1 pending HITL agent proposal |
| Audit | Hash-chained governance log that verifies clean |

## Import, then open the UI

From the repository root (after `bastion` is on your `PATH`, or via `cargo run --`):

```bash
mkdir -p /tmp/bastion-showcase
alias bastion-showcase='bastion --data-dir /tmp/bastion-showcase --config /tmp/bastion-showcase/config.toml'

bastion-showcase import examples/bastion-showcase
bastion-showcase doctor
bastion-showcase graph predict "Bastion Showcase"
bastion-showcase ui --case "Bastion Showcase"
```

Equivalent one-liner with Cargo:

```bash
cargo run -- --data-dir /tmp/bastion-showcase --config /tmp/bastion-showcase/config.toml import examples/bastion-showcase
cargo run -- --data-dir /tmp/bastion-showcase --config /tmp/bastion-showcase/config.toml ui --case "Bastion Showcase" --no-open
```

Inside the SPA: press `?` for keyboard chords (`g o` Overview, `g t` Triad, `g g` Graph, …).

## Rebuild the checked-in JSON

Maintainers rewrite the archive from the typed builder:

```bash
cargo test --lib bastion_showcase::tests::write_checked_in_bastion_showcase_archive -- --ignored --nocapture
```

The Example Corp demo under [`examples/demo-case/`](../demo-case/) stays untouched — this showcase is additive.
