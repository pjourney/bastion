#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > bastion::model::MAX_BINARY_BYTES {
        return;
    }
    let _ = bastion::model::analyze_binary(data, "fuzz.bin");
});
