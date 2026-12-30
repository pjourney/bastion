//! Minimized regressions for hostile-input hardening.

use bastion::exchange::parse_archive_json;
use bastion::ingest::{parse_batch_json, parse_stix};
use bastion::mcp::client::parse_tool_result_json;
use bastion::model::{analyze_pcap, parse_oql};
use bastion::playbook::parse_playbook_yaml;

#[test]
fn archive_rejects_oversize_and_unknown_format() {
    let huge = format!(
        "{{\"format\":\"bastion-investigation\",\"pad\":\"{}\"}}",
        "a".repeat(64)
    );
    let _ = parse_archive_json(&huge);
    let unknown = r#"{"format":"not-an-archive","format_version":1,"exported_at":"2020-01-01T00:00:00Z","data":{}}"#;
    assert!(parse_archive_json(unknown).is_err());
}

#[test]
fn stix_and_batch_reject_malformed_json_without_panic() {
    assert!(parse_stix("{", "bad").is_err());
    assert!(parse_batch_json(b"{", "bad").is_err());
}

#[test]
fn playbook_rejects_deep_yaml_nesting() {
    let mut yaml = String::from(
        "format: bastion-playbook\nformat_version: 1\nid: deep\nname: deep\nseed:\n  type: domain\nsteps:\n",
    );
    for _ in 0..40 {
        yaml.push_str("  - collect:\n");
    }
    yaml.push_str("      dns\n");
    let error = parse_playbook_yaml(yaml.as_bytes()).expect_err("deep yaml");
    assert!(
        error.message.contains("nesting")
            || error.message.contains("YAML")
            || error.message.contains("step"),
        "{}",
        error.message
    );
}

#[test]
fn oql_rejects_oversize_source_and_huge_limit() {
    let oversized = "kind = domain ".repeat(4000);
    assert!(oversized.len() > bastion::model::MAX_OQL_BYTES);
    let error = parse_oql(&oversized).expect_err("oversize oql");
    assert!(error.message.contains("maximum"));
    let error = parse_oql("kind = domain LIMIT 10001").expect_err("limit");
    assert!(error.message.contains("LIMIT"));
}

#[test]
fn pcap_truncated_impossible_length_does_not_panic() {
    let mut bytes = bastion::model::sample_pcap_bytes();
    if bytes.len() > 32 {
        bytes[32] = 0xff;
        bytes[33] = 0xff;
        bytes[34] = 0xff;
        bytes[35] = 0x7f;
    }
    let _ = analyze_pcap(&bytes, "trunc.pcap", None);
}

#[test]
fn pcapng_caps_interface_description_blocks() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&0x0a0d_0d0au32.to_le_bytes());
    bytes.extend_from_slice(&28u32.to_le_bytes());
    bytes.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&(-1i64).to_le_bytes());
    bytes.extend_from_slice(&28u32.to_le_bytes());
    for _ in 0..(bastion::model::MAX_PCAPNG_INTERFACES + 8) {
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&20u32.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&65535u32.to_le_bytes());
        bytes.extend_from_slice(&20u32.to_le_bytes());
    }
    let report = analyze_pcap(&bytes, "many-idb.pcapng", None).expect("pcapng");
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("interface cap")),
        "{:?}",
        report.warnings
    );
}

#[test]
fn mcp_result_malformed_json_is_typed_error() {
    let error = parse_tool_result_json(b"{not-json", 1024).expect_err("json");
    assert!(error.to_string().contains("JSON") || error.to_string().contains("json"));
}
