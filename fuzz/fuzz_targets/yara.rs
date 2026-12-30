#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let (rules, artifact) = split_rules(data);
    if artifact.len() > bastion::model::MAX_YARA_BYTES {
        return;
    }
    if rules.len() > bastion::model::MAX_YARA_RULE_SOURCE_BYTES {
        return;
    }
    let rules_source = std::str::from_utf8(rules).ok();
    let _ = bastion::model::scan_yara_bytes(artifact, "fuzz.bin", rules_source);
    if let Some(source) = rules_source {
        let _ = bastion::model::list_rules(source);
    }
});

fn split_rules(data: &[u8]) -> (&[u8], &[u8]) {
    let rule_len = usize::from(u16::from_le_bytes([data[0], *data.get(1).unwrap_or(&0)]));
    let start = 2.min(data.len());
    let end = start.saturating_add(rule_len).min(data.len());
    (&data[start..end], &data[end..])
}
