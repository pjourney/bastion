# Security testing

Bastion treats investigation archives, STIX bundles, evidence batches, playbooks, OQL, packet captures, binaries, YARA rules, and MCP tool results as untrusted. Parsers return typed errors. They do not panic, and they enforce the size caps already used by ingest, studios, and CLI commands.

## What is covered

| Surface | Entry point | Cap |
| --- | --- | --- |
| Investigation archive (Format 6 and earlier, including the retired format tag) | `exchange::parse_archive_json` | 512 MiB JSON (`import.max_archive_bytes`) |
| STIX 2.1 bundle | `ingest::parse_stix` | 512 MiB (`import.max_stix_bytes`, `ingest::DEFAULT_MAX_BYTES`) |
| Evidence batch | `ingest::parse_batch_json` | 512 MiB (`import.max_batch_bytes`) |
| Playbook YAML | `playbook::parse_playbook_yaml` | 64 KiB, YAML depth 32, 4096 nodes |
| OQL | `model::parse_oql` | 32 KiB, nesting 32, `LIMIT` ≤ 10_000 |
| PCAP / PCAPNG | `model::analyze_pcap` | 32 MiB, 50_000 packets, 256 PCAPNG interfaces |
| ELF / PE / Mach-O | `model::analyze_binary` | 16 MiB |
| YARA rules and scanner | `model::scan_yara_bytes` | 16 MiB artifact, 256 KiB rules |
| MCP tool results | `mcp::client::parse_tool_result_json` | caller `max_response_bytes` (default 256 KiB) |

Seed corpora under `fuzz/corpus/` use documentation-range fixtures only (`example.com`, `192.0.2.0/24`, bundled demo archives).

## Large-case export sizes

Measured with `--features synth` on the deterministic synth generator (`SynthSpec::new`, default seed):

| Case | Archive JSON (pretty Format 6) | STIX 2.1 (pretty) |
| --- | --- | --- |
| 10_000 entities | 25_002_438 bytes | 22_521_334 bytes |
| 100_000 entities | 250_578_577 bytes | 224_511_504 bytes |

Default import caps are 512 MiB (`536_870_912` bytes): about 2.1× the 100k archive and 2.4× the 100k STIX export. The same defaults apply to `collectors.max_ingest_bytes` so `bastion ingest` can read those files. Caps are configurable in `[import]` and must be in `1..=2 GiB`. Oversize errors name the actual size, the limit, and the config key.

OQL `LIMIT` is capped at 10_000. UI presets use `LIMIT` 25–50, the visual query builder defaults to 100 and refuses values above 500, and the CLI / API OQL entry points have no larger default page size. 10_000 stays above those callers.

`cargo test --all-targets --features mcp-fake` runs the synth 10k export→import round-trip under the default caps. The 100k round-trip is `#[ignore]` because it is too slow for pull-request CI:

```bash
cargo test --lib synth_100k_export_import -- --ignored --nocapture
```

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
