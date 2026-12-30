# Security testing

Bastion treats investigation archives, STIX bundles, evidence batches, playbooks, OQL, packet captures, binaries, YARA rules, and MCP tool results as untrusted. Parsers return typed errors. They do not panic, and they enforce the size caps already used by ingest, studios, and CLI commands.

## What is covered

| Surface | Entry point | Cap |
| --- | --- | --- |
| Investigation archive (Format 6 and earlier, including the retired format tag) | `exchange::parse_archive_json` | 32 MiB JSON |
| STIX 2.1 bundle | `ingest::parse_stix` | 20 MiB (`ingest::DEFAULT_MAX_BYTES`) |
| Evidence batch | `ingest::parse_batch_json` | 20 MiB |
| Playbook YAML | `playbook::parse_playbook_yaml` | 64 KiB, YAML depth 32, 4096 nodes |
| OQL | `model::parse_oql` | 32 KiB, nesting 32, `LIMIT` ≤ 10_000 |
| PCAP / PCAPNG | `model::analyze_pcap` | 32 MiB, 50_000 packets, 256 PCAPNG interfaces |
| ELF / PE / Mach-O | `model::analyze_binary` | 16 MiB |
| YARA rules and scanner | `model::scan_yara_bytes` | 16 MiB artifact, 256 KiB rules |
| MCP tool results | `mcp::client::parse_tool_result_json` | caller `max_response_bytes` (default 256 KiB) |

Seed corpora under `fuzz/corpus/` use documentation-range fixtures only (`example.com`, `192.0.2.0/24`, bundled demo archives).

## Local fuzzing

Fuzzing needs a nightly toolchain and `cargo-fuzz`. The `fuzz/` crate is excluded from the main workspace.

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
cargo +nightly fuzz run pcap fuzz/corpus/pcap -- -max_total_time=600 -dict=fuzz/dictionaries/pcap.dict
```

Replace `pcap` with `archive`, `stix`, `batch`, `playbook`, `oql`, `binary`, `yara`, or `mcp_result`. Give packet captures, binaries, YAML, and archives a longer budget than the text parsers.

A crash, timeout, or OOM is a bug. Minimize the input, fix the parser at the root (checked arithmetic, length caps, recursion limits), and add a regression in `tests/parser_regressions.rs`.

## CI

Every pull request runs the stable-Rust property tests in `tests/parser_invariants.rs`:

- parsers never panic on bounded random input
- errors are typed and non-empty
- documented caps are enforced
- archive export→import, STIX export→import, and OQL print→parse round-trip

Those tests use a fixed seed and a bounded case count so CI stays deterministic.

A weekly GitHub Actions workflow (`.github/workflows/fuzz.yml`) runs each libFuzzer target for a short budget and uploads crash artifacts. It does not run on pull requests and does not block merges.

## Reporting

Follow [SECURITY.md](../SECURITY.md). Include the minimized input and the parser name. Do not attach real investigation data.
