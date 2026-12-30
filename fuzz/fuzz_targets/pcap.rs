#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > bastion::model::MAX_PCAP_BYTES {
        return;
    }
    let (capture, filter) = split_filter(data);
    let filter = filter.and_then(|bytes| std::str::from_utf8(bytes).ok());
    let _ = bastion::model::analyze_pcap(capture, "fuzz.pcap", filter);
});

fn split_filter(data: &[u8]) -> (&[u8], Option<&[u8]>) {
    if data.len() < 2 {
        return (data, None);
    }
    let filter_len = usize::from(data[0]);
    if filter_len == 0 || filter_len + 1 >= data.len() {
        return (data, None);
    }
    let split = data.len() - filter_len;
    (&data[..split], Some(&data[split..]))
}
