#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() as u64 > bastion::model::MAX_PLAYBOOK_BYTES {
        return;
    }
    let _ = bastion::playbook::parse_playbook_yaml(data);
});
