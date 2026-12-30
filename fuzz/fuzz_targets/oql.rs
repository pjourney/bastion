#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > bastion::model::MAX_OQL_BYTES {
        return;
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(query) = bastion::model::parse_oql(text) {
        let printed = bastion::model::print_oql(&query);
        let _ = bastion::model::parse_oql(&printed);
    }
});
