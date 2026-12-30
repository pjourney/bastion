#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() as u64 > bastion::ingest::DEFAULT_MAX_BYTES {
        return;
    }
    let Ok(text) = std::str::from_utf8(data) else {
        let _ = bastion::ingest::decode_text(data);
        return;
    };
    let _ = bastion::ingest::parse_stix(text, "fuzz");
});
