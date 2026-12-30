//! Writes documentation-range seed corpora for the cargo-fuzz targets.

use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    write_bytes(
        &root.join("corpus/pcap/seed_sample.pcap"),
        &bastion::model::sample_pcap_bytes(),
    );
    write_bytes(
        &root.join("corpus/pcap/seed_sample.pcapng"),
        &bastion::model::sample_pcapng_bytes(),
    );
    write_bytes(
        &root.join("corpus/binary/seed_elf64"),
        &bastion::model::sample_elf64_bytes(),
    );
    write_bytes(
        &root.join("corpus/binary/seed_pe64"),
        &bastion::model::sample_pe64_bytes(),
    );
    write_bytes(
        &root.join("corpus/yara/seed_sample"),
        &prefixed_yara(
            bastion::model::builtin_rules().as_bytes(),
            &bastion::model::sample_yara_bytes(),
        ),
    );
}

fn prefixed_yara(rules: &[u8], artifact: &[u8]) -> Vec<u8> {
    let len = u16::try_from(rules.len()).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(2 + rules.len() + artifact.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&rules[..usize::from(len).min(rules.len())]);
    out.extend_from_slice(artifact);
    out
}

fn write_bytes(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("corpus dir");
    }
    fs::write(path, bytes).expect("write seed");
}
