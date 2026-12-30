//! Stable-Rust parser invariants for hostile input. These run in normal CI.

use std::fs;
use std::path::PathBuf;

use bastion::exchange::{parse_archive_json, serialize_archive_manifest};
use bastion::ingest::{parse_batch_json, parse_stix};
use bastion::mcp::client::parse_tool_result_json;
use bastion::model::{
    MAX_BINARY_BYTES, MAX_OQL_BYTES, MAX_OQL_LIMIT, MAX_PCAP_BYTES, MAX_PLAYBOOK_BYTES,
    MAX_YARA_BYTES, analyze_binary, analyze_pcap, parse_oql, print_oql, sample_elf64_bytes,
    sample_pcap_bytes, scan_yara_bytes,
};
use bastion::playbook::parse_playbook_yaml;
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngSeed};

const CASES: u32 = 64;
const SEED: u64 = 0xBA57_10A1_5EED_0001;

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: CASES,
        rng_seed: RngSeed::Fixed(SEED),
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

fn fixture(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(path)
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn archive_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        if let Ok(text) = std::str::from_utf8(&bytes) {
            match parse_archive_json(text) {
                Ok(manifest) => {
                    prop_assert!(manifest.format_version >= 1);
                    prop_assert!(manifest.format_version <= bastion::exchange::FORMAT_VERSION);
                }
                Err(error) => prop_assert!(!error.to_string().is_empty()),
            }
        }
    }

    #[test]
    fn stix_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        if let Ok(text) = std::str::from_utf8(&bytes) {
            match parse_stix(text, "prop") {
                Ok(report) => {
                    prop_assert!(report.batch.entities.len() <= bastion::ingest::MAX_OBJECTS);
                }
                Err(error) => prop_assert!(!error.message.is_empty()),
            }
        }
    }

    #[test]
    fn batch_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        match parse_batch_json(&bytes, "prop") {
            Ok(report) => {
                prop_assert!(report.batch.entities.len() <= bastion::ingest::MAX_OBJECTS);
            }
            Err(error) => prop_assert!(!error.message.is_empty()),
        }
    }

    #[test]
    fn playbook_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
        match parse_playbook_yaml(&bytes) {
            Ok(playbook) => prop_assert!(!playbook.id.is_empty()),
            Err(error) => prop_assert!(!error.message.is_empty()),
        }
    }

    #[test]
    fn oql_never_panics(text in ".{0,512}") {
        match parse_oql(&text) {
            Ok(query) => {
                if let Some(limit) = query.limit {
                    prop_assert!(limit <= MAX_OQL_LIMIT);
                }
                let printed = print_oql(&query);
                let reparsed = parse_oql(&printed).expect("printed OQL parses");
                prop_assert_eq!(reparsed, query);
            }
            Err(error) => prop_assert!(!error.message.is_empty()),
        }
    }

    #[test]
    fn pcap_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        match analyze_pcap(&bytes, "prop.pcap", None) {
            Ok(report) => {
                prop_assert!(report.packets.len() <= bastion::model::MAX_PCAP_RETURNED_PACKETS);
            }
            Err(error) => prop_assert!(!error.message.is_empty()),
        }
    }

    #[test]
    fn binary_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        match analyze_binary(&bytes, "prop.bin") {
            Ok(report) => {
                prop_assert!(report.strings.len() <= bastion::model::MAX_BINARY_STRINGS);
                prop_assert!(report.sections.len() <= bastion::model::MAX_BINARY_SECTIONS);
            }
            Err(error) => prop_assert!(!error.is_empty()),
        }
    }

    #[test]
    fn yara_never_panics(
        rules in ".{0,512}",
        artifact in prop::collection::vec(any::<u8>(), 0..2048),
    ) {
        match scan_yara_bytes(&artifact, "prop.bin", Some(&rules)) {
            Ok(report) => {
                prop_assert!(report.matches.len() <= bastion::model::MAX_YARA_RULES);
            }
            Err(error) => prop_assert!(!error.message.is_empty()),
        }
    }

    #[test]
    fn mcp_result_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        match parse_tool_result_json(&bytes, 256 * 1024) {
            Ok(result) => prop_assert!(result.raw_json.len() <= 256 * 1024),
            Err(error) => prop_assert!(!error.to_string().is_empty()),
        }
    }
}

#[test]
fn archive_export_import_round_trip() {
    let text = fs::read_to_string(fixture(
        "tests/fixtures/archives/v1-minimal/investigation.osint.json",
    ))
    .expect("fixture");
    let manifest = parse_archive_json(&text).expect("parse");
    let exported = serialize_archive_manifest(&manifest).expect("serialize");
    let again = parse_archive_json(&exported).expect("reparse");
    assert_eq!(again.data.investigation.id, manifest.data.investigation.id);
    assert_eq!(again.data.entities.len(), manifest.data.entities.len());
    assert_eq!(again.format, bastion::exchange::ARCHIVE_FORMAT);
}

#[test]
fn stix_export_import_round_trip() {
    let text = fs::read_to_string(fixture(
        "tests/fixtures/archives/v1-minimal/investigation.osint.json",
    ))
    .expect("fixture");
    let manifest = parse_archive_json(&text).expect("parse");
    let bundle = bastion::ingest::export_stix_bundle(&manifest.data);
    let json = serde_json::to_string(&bundle).expect("json");
    let report = parse_stix(&json, "round-trip").expect("stix import");
    assert!(!report.batch.entities.is_empty() || !manifest.data.entities.is_empty());
}

#[test]
fn oql_print_parse_round_trip() {
    let source = r#"kind = domain AND label ~ "example.com" ORDER BY label ASC LIMIT 25"#;
    let query = parse_oql(source).expect("parse");
    let printed = print_oql(&query);
    let again = parse_oql(&printed).expect("reprint");
    assert_eq!(again, query);
}

#[test]
fn parser_caps_are_enforced() {
    let oversized_archive = "x".repeat(65);
    let archive_error = bastion::exchange::parse_archive_json_with_limit(&oversized_archive, 64)
        .expect_err("archive cap");
    let archive_text = archive_error.to_string();
    assert!(archive_text.contains("65 bytes"), "{archive_text}");
    assert!(
        archive_text.contains("maximum is 64 bytes"),
        "{archive_text}"
    );
    assert!(
        archive_text.contains(bastion::exchange::ARCHIVE_BYTES_CONFIG_KEY),
        "{archive_text}"
    );
    let oversized_stix = "x".repeat(65);
    let stix_error =
        bastion::ingest::parse_stix_with_limit(&oversized_stix, "cap", 64).expect_err("stix cap");
    assert!(
        stix_error.message.contains("65 bytes"),
        "{}",
        stix_error.message
    );
    assert!(
        stix_error.message.contains("maximum is 64 bytes"),
        "{}",
        stix_error.message
    );
    assert!(
        stix_error
            .message
            .contains(bastion::ingest::STIX_BYTES_CONFIG_KEY),
        "{}",
        stix_error.message
    );

    let oversized_batch = vec![b'x'; 65];
    let batch_error = bastion::ingest::parse_batch_json_with_limit(&oversized_batch, "cap", 64)
        .expect_err("batch cap");
    assert!(
        batch_error.message.contains("65 bytes"),
        "{}",
        batch_error.message
    );
    assert!(
        batch_error.message.contains("maximum is 64 bytes"),
        "{}",
        batch_error.message
    );
    assert!(
        batch_error
            .message
            .contains(bastion::ingest::BATCH_BYTES_CONFIG_KEY),
        "{}",
        batch_error.message
    );

    let oversized_playbook = vec![b'a'; (MAX_PLAYBOOK_BYTES as usize) + 1];
    assert!(parse_playbook_yaml(&oversized_playbook).is_err());

    let oversized_oql = "k".repeat(MAX_OQL_BYTES + 1);
    assert!(parse_oql(&oversized_oql).is_err());
    assert!(parse_oql(&format!("kind = domain LIMIT {}", MAX_OQL_LIMIT + 1)).is_err());

    let oversized_pcap = vec![0u8; MAX_PCAP_BYTES + 1];
    assert!(analyze_pcap(&oversized_pcap, "cap.pcap", None).is_err());

    let oversized_binary = vec![0u8; MAX_BINARY_BYTES + 1];
    assert!(analyze_binary(&oversized_binary, "cap.bin").is_err());

    let oversized_yara = vec![0u8; MAX_YARA_BYTES + 1];
    assert!(scan_yara_bytes(&oversized_yara, "cap.bin", None).is_err());

    let oversized_mcp = vec![b'{'; 256 * 1024 + 1];
    assert!(parse_tool_result_json(&oversized_mcp, 256 * 1024).is_err());
}

#[test]
fn sample_artifacts_still_parse() {
    analyze_pcap(&sample_pcap_bytes(), "sample.pcap", None).expect("pcap");
    analyze_binary(&sample_elf64_bytes(), "sample.elf").expect("elf");
}
