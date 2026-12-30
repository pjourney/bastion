#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() as u64 > bastion::ingest::DEFAULT_MAX_BYTES {
        return;
    }
    let _ = bastion::ingest::parse_batch_json(data, "fuzz");
});
